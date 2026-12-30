/*
 * TFC - Onion-routed, endpoint secure messaging system
 * Copyright (C) 2013-2027  Markus Ottela
 *
 * This file is part of TFC.
 * TFC is free software: you can redistribute it and/or modify it under the terms
 * of the GNU General Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version. TFC is
 * distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without
 * even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
 * See the GNU General Public License for more details. You should have received a
 * copy of the GNU General Public License along with TFC. If not, see
 * <https://www.gnu.org/licenses/>.
 *
 * ---
 *
 * This LLM port is based on the public-domain Reed-Solomon
 * library by Tomer Filiba, rotorgit, and Stephen Larroque:
 *   https://github.com/tomerfiliba-org/reedsolomon/blob/master/src/reedsolo/reedsolo.py
 *
 * The explanations include formatting changes, Rust-specific
 * adaptations, and corrections to factual inaccuracies in the
 * source comments. See also the tutorial for the library at
 *   https://en.wikiversity.org/wiki/Reed%E2%80%93Solomon_codes_for_coders
 */


#![forbid(unsafe_code)]
#![allow(clippy::useless_conversion)]

//! Encode and repair byte streams with errors-and-erasures Reed-Solomon codes.
//!
//! This implementation uses GF(2^8): symbols are bytes and each codeword,
//! including its ECC symbols, has at most 255 symbols. Longer streams are
//! split into independent chunks by `RSCodec`.
//!
//! With `nsym` ECC symbols per chunk, correction is guaranteed when
//! `2 * errors + erasures <= nsym`. An erasure is a corrupted symbol whose
//! position is known. Both message and ECC symbols can be repaired.


use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyModule;


/// Store one codec's parameters, field tables, and encoding polynomial.
///
/// Each codec owns its precomputed tables, so codecs with different parameters
/// can be used without saving or restoring global Galois Field state.
#[derive(Debug, Clone)]
struct RsCtx {
    nsym      : usize,
    nsize     : usize,
    fcr       : i32,
    prim      : u16,
    generator : u8,
    gf_log    : [u8; 256],
    gf_exp    : [u8; 512],
    gen       : Vec<u8>,
}

/// Describe invalid codec arguments or a failed Reed-Solomon operation.
#[derive(Debug, Clone)]
enum RsErr {
    Arg(&'static str),
    TooLong(&'static str),
    TooManyErasures,
    Locate,
    Correct,
}

impl RsCtx {
    /// Initialize the Reed-Solomon parameters and precomputed field tables.
    ///
    /// `nsym` is the number of ECC symbols and `nsize` is the maximum length
    /// of a complete codeword. Message chunks therefore hold `nsize - nsym`
    /// bytes. This implementation supports only GF(2^8) with generator 2.
    ///
    /// `fcr` is the exponent of the first consecutive root of the encoding
    /// polynomial. `prim` represents the binary field polynomial, with one
    /// coefficient per bit. These parameters must match those of the encoder
    /// when decoding codewords produced by another codec. The caller must supply
    /// a degree-8 `prim` for which generator 2 visits all 255 nonzero field
    /// elements; this constructor does not check that polynomial property.
    fn new(nsym      : usize,
           nsize     : usize,
           fcr       : i32,
           prim      : u16,
           generator : u8
           ) -> Result<Self, RsErr> {

        if nsize == 0 || nsize > 255 {
            return Err(RsErr::Arg("nsize must be in 1..=255 for GF(2^8)"));
        }

        if nsym == 0 || nsym >= nsize {
            return Err(RsErr::Arg("nsym must be in 1..nsize-1"));
        }

        if generator != 2 {
            return Err(RsErr::Arg("only generator=2 is supported in this implementation"));
        }

        let mut ctx = RsCtx {
            nsym,
            nsize,
            fcr,
            prim,
            generator,
            gf_log : [0u8; 256],
            gf_exp : [0u8; 512],
            gen    : Vec::new(),
        };

        ctx.init_tables();
        ctx.gen = ctx.rs_generator_poly(nsym)?;

        Ok(ctx)
    }

    /// Precompute logarithm and anti-log tables for faster field arithmetic.
    ///
    /// Multiplication uses the identity
    /// `alpha^(log_alpha(x) + log_alpha(y)) = x * y`, with alpha = 2.
    /// Successive powers of alpha are reduced by the binary polynomial `prim`
    /// to stay inside GF(2^8). Addition and subtraction are both XOR.
    /// `prim` must make alpha a primitive field element: its powers must visit
    /// every nonzero value once before repeating. Integer primality of the
    /// generator is not the criterion for generating valid field tables.
    ///
    /// The exponent table repeats after 255 entries. Extending it allows
    /// multiplication to add logarithms without reducing the sum modulo 255.
    /// Zero has no logarithm; callers must handle it separately.
    fn init_tables(&mut self) {
        self.gf_log = [0u8; 256];
        self.gf_exp = [0u8; 512];

        let mut x: u16 = 1;

        for i in 0..255 {
            self.gf_exp[i]                   = (x & 0xFF) as u8;
            self.gf_log[(x & 0xFF) as usize] = i as u8;

            x <<= 1;
            if (x & 0x100) != 0 {
                // Reduce the overflow by the binary field polynomial.
                x ^= self.prim;
            }
            x &= 0x1FF;
        }

        for i in 255..512 {
            self.gf_exp[i] = self.gf_exp[i - 255];
        }
    }

    /// Multiply two numbers in the binary Galois Field.
    #[inline]
    fn gf_mul(&self,
              x: u8,
              y: u8
              ) -> u8 {
        if x == 0 || y == 0 {
            return 0;
        }
        let lx = self.gf_log[x as usize] as usize;
        let ly = self.gf_log[y as usize] as usize;
        self.gf_exp[lx + ly]
    }

    /// Divide two numbers in the binary Galois Field, rejecting a zero divisor.
    #[inline]
    fn gf_div(&self,
              x: u8,
              y: u8
              ) -> Result<u8, RsErr> {

        if y == 0 {
            return Err(RsErr::Arg("division by zero in GF"));
        }

        if x == 0 {
            return Ok(0);
        }

        let lx = self.gf_log[x as usize] as i32;
        let ly = self.gf_log[y as usize] as i32;

        let mut r = lx + 255 - ly;

        r %= 255;
        if r < 0 {
            r += 255;
        }

        Ok(self.gf_exp[r as usize])
    }

    /// Get the multiplicative inverse of a nonzero Galois Field value.
    ///
    /// This is equivalent to dividing 1 by `x`; zero has no inverse.
    #[inline]
    fn gf_inverse(&self, x: u8) -> Result<u8, RsErr> {

        if x == 0 {
            return Err(RsErr::Arg("inverse(0) undefined"));
        }

        Ok(self.gf_exp[255 - self.gf_log[x as usize] as usize])
    }

    /// Raise `x` to a power in the binary Galois Field.
    ///
    /// Negative powers of nonzero values use the field's multiplicative period
    /// of 255. A zero exponent returns 1, including when `x` is zero; all other
    /// powers of zero return 0 in this implementation.
    #[inline]
    fn gf_pow(&self, x: u8, power: i32) -> u8 {

        if power == 0 {
            return 1;
        }

        if x == 0 {
            return 0;
        }

        let logx  = self.gf_log[x as usize] as i32;
        let mut r = (logx * power) % 255;

        if r < 0 {
            r += 255;
        }

        self.gf_exp[r as usize]
    }

    /// Add two Galois Field polynomials by aligning their constant terms.
    ///
    /// Coefficients are ordered from highest degree to constant term. Pad the
    /// shorter polynomial on the left and XOR coefficients of equal degree.
    fn gf_poly_add_aligned(p: &[u8], q: &[u8]) -> Vec<u8> {

        let r_len = p.len().max(q.len());
        let mut r = vec![0u8; r_len];

        r[r_len - p.len()..].copy_from_slice(p);

        let off = r_len - q.len();
        for i in 0..q.len() {
            r[off + i] ^= q[i];
        }

        r
    }

    /// Multiply every coefficient of a Galois Field polynomial by `x`.
    fn gf_poly_scale(&self,
                     p: &[u8],
                     x: u8
                     ) -> Vec<u8> {

        p.iter().map(|&c| self.gf_mul(c, x)).collect()
    }

    /// Multiply two nonempty polynomials in the binary Galois Field.
    ///
    /// Precompute the logarithms of `p` to avoid repeating table lookups in the
    /// nested loop. Each coefficient of `p` is multiplied by each coefficient
    /// of `q`, and products of equal degree are combined with XOR.
    fn gf_poly_mul(&self,
                   p: &[u8],
                   q: &[u8]
                   ) -> Vec<u8> {

        let mut r = vec![0u8; p.len() + q.len() - 1];

        let lp: Vec<u8> = p.iter().map(|&c| self.gf_log[c as usize]).collect();

        for (j, &qj) in q.iter().enumerate() {
            if qj == 0 {
                continue;
            }
            let lq = self.gf_log[qj as usize] as usize;

            for (i, &pi) in p.iter().enumerate() {
                // log(0) is undefined, so zero coefficients contribute nothing.
                if pi == 0 {
                    continue;
                }

                let li = lp[i] as usize;

                r[i + j] ^= self.gf_exp[li + lq];
            }
        }

        r
    }

    /// Evaluate a nonempty Galois Field polynomial at `x` using Horner's scheme.
    ///
    /// Coefficients run from highest degree to constant term, so each step
    /// multiplies the accumulated value by `x` before adding the next term.
    fn gf_poly_eval(&self,
                    poly : &[u8],
                    x    : u8
                    ) -> u8 {
        let mut y = poly[0];
        for &c in &poly[1..] {
            y = self.gf_mul(y, x) ^ c;
        }
        y
    }

    /// Divide Galois Field polynomials using Extended Synthetic Division.
    ///
    /// Coefficients must run from highest degree to constant term:
    /// `1 + 2*x + 5*x^2` is represented by `[5, 2, 1]`.
    /// The divisor must be nonempty and monic (its leading coefficient is 1),
    /// and the dividend must have at least `divisor.len() - 1` coefficients.
    ///
    /// Return the quotient and remainder. The remainder occupies the last
    /// `divisor.len() - 1` coefficients, including any leading zero padding.
    /// Its degree is strictly less than the divisor's degree.
    fn gf_poly_div(&self,
                   dividend : &[u8],
                   divisor  : &[u8]
                   ) -> (Vec<u8>, Vec<u8>) {

        let mut msg_out = dividend.to_vec();

        for i in 0..(dividend.len() - (divisor.len() - 1)) {
            // Reuse the updated dividend coefficient from the preceding steps.
            let coef = msg_out[i];
            if coef != 0 {
                // The leading coefficient is 1. Start with the next term.
                for j in 1..divisor.len() {
                    let dj = divisor[j];
                    if dj != 0 {
                        msg_out[i + j] ^= self.gf_mul(dj, coef);
                    }
                }
            }
        }

        let sep = dividend.len() - (divisor.len() - 1);
        let q   = msg_out[..sep].to_vec();
        let r   = msg_out[sep..].to_vec();

        (q, r)
    }

    /// Generate the polynomial needed to encode a Reed-Solomon message.
    ///
    /// Multiply the linear factors with roots `generator^(fcr + i)` for
    /// `i` in `0..nsym`. The resulting monic polynomial has degree `nsym`.
    /// This encoding polynomial is distinct from the irreducible binary
    /// polynomial `prim` used to define field arithmetic.
    fn rs_generator_poly(&self, nsym: usize) -> Result<Vec<u8>, RsErr> {

        let mut g: Vec<u8> = vec![1];

        for i in 0..nsym {
            let a    = self.gf_pow(self.generator, (i as i32) + self.fcr);
            let term = [1u8, a];

            g = self.gf_poly_mul(&g, &term);
        }

        Ok(g)
    }

    /// Encode one message chunk by appending its Reed-Solomon ECC symbols.
    ///
    /// Pad the message with `nsym` zero coefficients, then divide by the
    /// precomputed generator polynomial using Extended Synthetic Division.
    /// The remainder is the ECC block; append it to the original message to
    /// form a systematic codeword of at most 255 symbols.
    ///
    /// See <https://research.swtch.com/field> for polynomial division in GF(256).
    fn rs_encode_msg(&self, msg: &[u8]) -> Result<Vec<u8>, RsErr> {

        if msg.len() + self.nsym > 255 {
            return Err(RsErr::TooLong("message too long for GF(256)"));
        }

        let mut dividend = Vec::with_capacity(msg.len() + self.nsym);
        dividend.extend_from_slice(msg);
        dividend.extend(std::iter::repeat_n(0u8, self.nsym));

        let (_q, rem) = self.gf_poly_div(&dividend, &self.gen);

        let mut out = Vec::with_capacity(msg.len() + self.nsym);
        out.extend_from_slice(msg);
        out.extend_from_slice(&rem);

        Ok(out)
    }

    /// Compute the syndrome values of a received codeword.
    ///
    /// Evaluate the message polynomial at each of the `nsym` consecutive roots
    /// of the encoding polynomial. This is a finite-field transform of the
    /// received word; a valid codeword has zero at every evaluation.
    ///
    /// Prepend a zero to the syndrome sequence. This shifts its indices by one,
    /// so subsequent computations must account for the extra entry. Forney
    /// syndromes remove it before the Berlekamp-Massey iterations.
    /// Individual syndrome values can be zero even when the word is corrupted;
    /// only an all-zero sequence establishes that the word is a valid codeword.
    fn rs_calc_syndromes(&self, msg: &[u8]) -> Vec<u8> {

        let mut synd = vec![0u8; self.nsym + 1];
        synd[0] = 0;

        for i in 0..self.nsym {
            let x = self.gf_pow(self.generator, (i as i32) + self.fcr);
            synd[i + 1] = self.gf_poly_eval(msg, x);
        }

        synd
    }

    /// Compute modified syndromes that hide known erasures from error finding.
    ///
    /// Convert zero-based codeword positions to coefficient degrees with
    /// `nmess - 1 - position`, then remove each erasure's contribution.
    /// Berlekamp-Massey can then locate only the errors with unknown positions.
    ///
    /// Remove the leading zero from the original syndromes, but leave the
    /// unused tail after erasure processing. The locator calculation uses only
    /// `nsym - erase_count` entries. This differs from Forney's algorithm for
    /// computing error magnitudes once their positions are known.
    fn rs_forney_syndromes(&self,
                          synd          : &[u8],
                          erase_pos_abs : &[usize],
                          nmess         : usize
                          ) -> Vec<u8> {

        let mut fsynd = synd[1..].to_vec();

        for &p in erase_pos_abs {
            let erase_pos_reversed = (nmess - 1) as i32 - (p as i32);

            let x = self.gf_pow(self.generator, erase_pos_reversed);

            for j in 0..(fsynd.len() - 1) {
                fsynd[j] = self.gf_mul(fsynd[j], x) ^ fsynd[j + 1];
            }
        }

        fsynd
    }

    /// Find the error locator polynomial with the Berlekamp-Massey algorithm.
    ///
    /// Use Forney syndromes with the leading zero removed and known erasures
    /// hidden. The algorithm iteratively estimates the locator polynomial;
    /// each discrepancy indicates whether the current estimate needs updating.
    /// Only `nsym - erase_count` iterations are needed because the erasures
    /// have already been accounted for in the modified syndromes.
    ///
    /// Return only the locator coefficients, from highest degree to constant
    /// term. The errata evaluator is computed separately during correction.
    fn rs_find_error_locator(&self,
                            fsynd       : &[u8],
                            erase_count : usize
                            ) -> Result<Vec<u8>, RsErr> {
        let mut err_loc: Vec<u8> = vec![1];
        let mut old_loc: Vec<u8> = vec![1];

        let iters = self.nsym - erase_count;

        for i in 0..iters {
            let k = i;

            // Compute only the k-th term of the locator/syndrome product.
            let mut delta = fsynd[k];
            for j in 1..err_loc.len() {
                let a = err_loc[err_loc.len() - 1 - j];
                let b = fsynd[k - j];

                delta ^= self.gf_mul(a, b);
            }

            // Multiplication by x shifts the previous estimate to the next degree.
            old_loc.push(0);

            if delta != 0 {
                if old_loc.len() > err_loc.len() {
                    // Berlekamp-Massey rule B: replace the shorter estimate and
                    // rescale the saved locator for subsequent discrepancies.
                    let prev_err = err_loc.clone();
                    let prev_old = old_loc.clone();

                    let new_loc = self.gf_poly_scale(&prev_old, delta);
                    let invd    = self.gf_inverse(delta)?;
                    let new_old = self.gf_poly_scale(&prev_err, invd);

                    err_loc = new_loc;
                    old_loc = new_old;
                }

                let scaled = self.gf_poly_scale(&old_loc, delta);
                err_loc = Self::gf_poly_add_aligned(&err_loc, &scaled);
            }
        }

        // Leading zeros must not inflate the locator's degree (the error count).
        while err_loc.len() > 1 && err_loc[0] == 0 {
            err_loc.remove(0);
        }

        let errs = err_loc.len().saturating_sub(1);
        if errs >= 1 && (errs.saturating_sub(erase_count)) * 2 + erase_count > self.nsym {
            return Err(RsErr::Correct);
        }

        Ok(err_loc)
    }

    /// Find error positions by trying the roots of the error locator polynomial.
    ///
    /// This is a brute-force variant of Chien search: evaluate the polynomial
    /// at successive powers of the generator for the `nmess` codeword symbols.
    /// Supply the locator with its coefficients reversed from the order
    /// returned by Berlekamp-Massey.
    ///
    /// Return zero-based codeword positions. The number of roots found must
    /// equal the locator's degree; otherwise the errors cannot be located.
    fn rs_find_errors(&self,
                     err_loc : &[u8],
                     nmess   : usize
                     ) -> Result<Vec<usize>, RsErr> {
        let errs = err_loc.len().saturating_sub(1);

        let mut err_pos = Vec::with_capacity(errs);

        for i in 0..nmess {
            let x = self.gf_pow(self.generator, i as i32);
            if self.gf_poly_eval(err_loc, x) == 0 {
                err_pos.push(nmess - 1 - i);
            }
        }

        if err_pos.len() != errs {
            return Err(RsErr::Locate);
        }

        Ok(err_pos)
    }

    /// Compute an errata locator polynomial from known error or erasure positions.
    ///
    /// Positions must be coefficient degrees, rather than byte indices:
    /// a symbol at index `p` in a codeword of length `n` has degree `n - 1 - p`.
    /// For example, indices `[1, 4]` in a 20-symbol codeword become `[18, 15]`.
    ///
    /// Form the product of `1 - x * generator^degree` for all supplied degrees.
    /// In the binary Galois Field subtraction is XOR, so each linear factor is
    /// represented by `[generator^degree, 1]`.
    fn rs_find_errata_locator(&self, coef_pos: &[i32]) -> Vec<u8> {
        let mut e_loc: Vec<u8> = vec![1];

        for &i in coef_pos {
            let a    = self.gf_pow(self.generator, i);
            let term = [a, 1u8];

            e_loc = self.gf_poly_mul(&e_loc, &term);
        }

        e_loc
    }

    /// Compute the errata evaluator polynomial Omega from syndromes and a locator.
    ///
    /// `Omega(x) = (synd(x) * err_loc(x)) mod x^(nsym + 1)`.
    /// With coefficients ordered from highest degree to constant term, division
    /// by this power of `x` is equivalent to keeping the last `nsym + 1` terms.
    /// The caller supplies the syndromes in the polynomial order needed here.
    fn rs_find_error_evaluator(&self,
                              synd    : &[u8],
                              err_loc : &[u8],
                              nsym    : usize
                              ) -> Vec<u8> {
        let mul  = self.gf_poly_mul(synd, err_loc);
        let keep = (nsym + 1).min(mul.len());

        mul[mul.len() - keep..].to_vec()
    }

    /// Repair known errors and erasures in place with Forney's algorithm.
    ///
    /// `err_pos` contains zero-based positions of all damaged symbols, including
    /// any ECC symbols. Use the original syndromes, rather than the modified
    /// Forney syndromes, because both errors and erasures must be corrected.
    ///
    /// Build the combined errata locator and evaluator, then compute each
    /// magnitude using the product form of the locator derivative at the inverse
    /// error location. Adjust the numerator for `fcr` and XOR the magnitudes
    /// into the codeword to subtract the corruption values.
    ///
    /// See Blahut, Algebraic Codes for Data Transmission, pp. 196-197, for the
    /// formal derivative used as the denominator of Forney's algorithm.
    fn rs_correct_errata(&self,
                        msg     : &mut [u8],
                        synd    : &[u8],
                        err_pos : &[usize]
                        ) -> Result<(), RsErr> {

        let nmess = msg.len();

        let coef_pos: Vec<i32> = err_pos.iter().map(|&p| (nmess - 1 - p) as i32).collect();

        let err_loc = self.rs_find_errata_locator(&coef_pos);

        // Reverse the syndrome sequence into the polynomial order for Omega.
        let mut synd_rev = synd.to_vec();
        synd_rev.reverse();

        let mut err_eval = self.rs_find_error_evaluator(&synd_rev, &err_loc, err_loc.len() - 1);
        err_eval.reverse();

        let mut x: Vec<u8> = Vec::with_capacity(coef_pos.len());
        for &cp in &coef_pos {
            // generator^(- (255 - degree)) equals generator^degree in GF(256).
            let pos = 255 - cp;
            x.push(self.gf_pow(self.generator, -pos));
        }

        let mut e = vec![0u8; nmess];

        for (i, &xi) in x.iter().enumerate() {
            let xi_inv = self.gf_inverse(xi)?;

            // Product over every other error/erasure, not just the unknown errors.
            // For Lambda(x) = prod(1 - Xj*x), this is Lambda'(1/Xi) / Xi.
            let mut err_loc_prime = 1u8;
            for (j, &xj) in x.iter().enumerate() {
                if j == i {
                    continue;
                }

                let term = 1u8 ^ self.gf_mul(xi_inv, xj);

                err_loc_prime = self.gf_mul(err_loc_prime, term);
            }

            let mut err_eval_rev = err_eval.clone();
            err_eval_rev.reverse();

            let mut y = self.gf_poly_eval(&err_eval_rev, xi_inv);

            // Account for the exponent of the first consecutive encoding root.
            y = self.gf_mul(self.gf_pow(xi, 1 - self.fcr), y);

            let magnitude = self.gf_div(y, err_loc_prime)?;
            e[err_pos[i]] = magnitude;
        }

        // Subtraction is XOR in this field; apply it to message and ECC alike.
        for i in 0..nmess {
            msg[i] ^= e[i];
        }

        Ok(())
    }

    /// Decode one codeword, returning its repaired message and ECC separately.
    ///
    /// Erasure positions are zero-based indices within this codeword. Set those
    /// symbols to zero before computing the syndromes, hide them with Forney
    /// syndromes while locating unknown errors, then repair all errata using
    /// the original syndromes. With `only_erasures`, skip unknown-error finding
    /// and attempt correction only at the supplied positions.
    ///
    /// Recompute the syndromes after repair and reject a nonzero result. Beyond
    /// the correction bound, a zero result can still describe a different valid
    /// codeword, so successful decoding does not guarantee the original message.
    fn rs_correct_msg(&self,
                      codeword      : &[u8],
                      erase_pos_abs : Option<&[usize]>,
                      only_erasures : bool
                      ) -> Result<(Vec<u8>, Vec<u8>), RsErr> {

        if codeword.len() > self.nsize {
            return Err(RsErr::TooLong("chunk longer than nsize"));
        }

        if codeword.len() < self.nsym {
            return Err(RsErr::Arg("codeword shorter than nsym"));
        }

        let mut msg_out = codeword.to_vec();

        let erase_pos = erase_pos_abs.unwrap_or(&[]);
        if erase_pos.len() > self.nsym {
            return Err(RsErr::TooManyErasures);
        }

        for &p in erase_pos {
            if p >= msg_out.len() {
                return Err(RsErr::Arg("erase_pos out of range"));
            }
            msg_out[p] = 0;
        }

        let mut synd = self.rs_calc_syndromes(&msg_out);
        if synd.iter().all(|&x| x == 0) {
            let (m, ecc) = msg_out.split_at(msg_out.len() - self.nsym);
            return Ok((m.to_vec(), ecc.to_vec()));
        }

        let mut err_pos: Vec<usize> = Vec::new();

        if !only_erasures {
            let fsynd   = self.rs_forney_syndromes(&synd, erase_pos, msg_out.len());
            let err_loc = self.rs_find_error_locator(&fsynd, erase_pos.len())?;

            let mut err_loc_rev = err_loc.clone();
            err_loc_rev.reverse();

            err_pos = self.rs_find_errors(&err_loc_rev, msg_out.len())?;
        }

        let mut all_pos = Vec::with_capacity(erase_pos.len() + err_pos.len());
        all_pos.extend_from_slice(erase_pos);
        all_pos.extend_from_slice(&err_pos);

        self.rs_correct_errata(&mut msg_out, &synd, &all_pos)?;

        synd = self.rs_calc_syndromes(&msg_out);
        if !synd.iter().all(|&x| x == 0) {
            return Err(RsErr::Correct);
        }

        let (m, ecc) = msg_out.split_at(msg_out.len() - self.nsym);

        Ok((m.to_vec(), ecc.to_vec()))
    }

    /// Encode a message of any length by appending ECC to each message chunk.
    ///
    /// Split the input into at most `nsize - nsym` bytes per chunk so that each
    /// encoded codeword fits within `nsize`. The final chunk may be shorter.
    fn encode_stream(&self, data: &[u8]) -> Result<Vec<u8>, RsErr> {
        let mut out = Vec::new();

        let chunk_msg_len = self.nsize - self.nsym;

        for chunk in data.chunks(chunk_msg_len) {
            out.extend_from_slice(&self.rs_encode_msg(chunk)?);
        }

        Ok(out)
    }

    /// Repair a codeword stream by decoding each chunk independently.
    ///
    /// Erasure positions are zero-based indices in the entire encoded stream;
    /// translate them to local positions for the corresponding codeword chunk.
    /// Return the concatenated repaired messages and the concatenated repaired
    /// codewords (messages plus ECC), which can be passed to `check_stream`.
    fn decode_stream(&self,
                     data          : &[u8],
                     erase_pos_abs : Option<&[usize]>,
                     only_erasures : bool
                     ) -> Result<(Vec<u8>, Vec<u8>), RsErr> {
        let mut dec      = Vec::new();
        let mut dec_full = Vec::new();

        let mut erase = erase_pos_abs.unwrap_or(&[]).to_vec();
        erase.sort_unstable();

        for (chunk_index, chunk) in data.chunks(self.nsize).enumerate() {
            let start = chunk_index * self.nsize;
            let end   = start + chunk.len();

            // The exclusive end keeps a boundary erasure in the following chunk.
            let epos: Vec<usize> = erase
                .iter()
                .copied()
                .filter(|p| *p >= start && *p < end)
                .map(|p| p - start)
                .collect();

            let (m, ecc) = self.rs_correct_msg(chunk, Some(&epos), only_erasures)?;
            dec.extend_from_slice(&m);
            dec_full.extend_from_slice(&m);
            dec_full.extend_from_slice(&ecc);
        }

        Ok((dec, dec_full))
    }

    /// Check whether each codeword chunk has all-zero syndromes.
    ///
    /// Return one result per chunk. A zero syndrome means the chunk is a valid
    /// codeword, but does not prove that it is the originally encoded codeword.
    fn check_stream(&self, data: &[u8]) -> Result<Vec<bool>, RsErr> {

        let mut out = Vec::new();

        for chunk in data.chunks(self.nsize) {
            let synd = self.rs_calc_syndromes(chunk);
            out.push(synd.iter().all(|&x| x == 0));
        }

        Ok(out)
    }
}


/// Translate a codec failure into a Python ValueError for the wrapper to handle.
fn rs_err_to_py(err: RsErr) -> PyErr {

    match err {
        RsErr::Arg(m)          => PyValueError::new_err(format!("ReedSolomonError: {m}")),
        RsErr::TooLong(m)      => PyValueError::new_err(format!("ReedSolomonError: {m}")),
        RsErr::TooManyErasures => PyValueError::new_err("ReedSolomonError: too many erasures"),
        RsErr::Locate          => PyValueError::new_err("ReedSolomonError: could not locate errors"),
        RsErr::Correct         => PyValueError::new_err("ReedSolomonError: could not correct message"),
    }
}


/// Encode and repair byte streams using Reed-Solomon correction symbols.
///
/// Use `encode` to append ECC symbols and `decode` to recover a damaged message.
/// `nsym` is the number of ECC symbols per chunk: it permits correction of up
/// to `floor(nsym / 2)` unknown errors, `nsym` known erasures, or a mixture
/// satisfying `2 * errors + erasures <= nsym` in each chunk.
///
/// Streams longer than one codeword are split automatically. All symbols are
/// bytes in GF(2^8), and each complete codeword has at most `nsize` symbols.
#[pyclass]
struct RSCodec {
    ctx : RsCtx,
}

#[allow(clippy::useless_conversion)]
#[pymethods]
impl RSCodec {
    /// Initialize a GF(2^8) Reed-Solomon encoder/decoder.
    ///
    /// `nsym` sets the ECC length and `nsize` sets the maximum message-plus-ECC
    /// chunk length, with `0 < nsym < nsize <= 255`. Only generator 2 is supported.
    /// `fcr` is the first consecutive root's exponent, and `prim` is the binary
    /// polynomial used to reduce field products. The default parameters are
    /// `fcr=0` and `prim=0x11d`; UAT/ADSB uses `fcr=120` and `prim=0x187`.
    ///
    /// Different valid field parameters preserve the correction capacity but
    /// change encoded symbols. Encoder and decoder parameters must match.
    /// The caller must choose a degree-8 `prim` for which generator 2 has order
    /// 255; the constructor does not verify that the field polynomial is valid.
    #[new]
    #[pyo3(signature = (nsym=10, nsize=255, fcr=0, prim=0x11d, generator=2))]
    fn new(nsym      : usize,
           nsize     : usize,
           fcr       : i32,
           prim      : u16,
           generator : u8
           ) -> PyResult<Self> {

        let ctx = RsCtx::new(nsym, nsize, fcr, prim, generator).map_err(rs_err_to_py)?;

        Ok(RSCodec { ctx })
    }

    /// Encode a message of any length by adding ECC symbols to each chunk.
    ///
    /// Each chunk holds at most `nsize - nsym` message bytes. Concatenate the
    /// codewords, including their ECC symbols, for transmission or storage.
    #[allow(clippy::useless_conversion)]
    fn encode(&self, data: &[u8]) -> PyResult<Vec<u8>> {

        self.ctx.encode_stream(data).map_err(rs_err_to_py)
    }

    /// Repair a message of any length by decoding its codeword chunks.
    ///
    /// Return `(repaired_message, repaired_message_with_ecc)`. The second result
    /// retains the ECC for each chunk and can be passed to `check`.
    ///
    /// `erase_pos` lists zero-based positions of known damaged symbols in the
    /// entire encoded stream, including ECC symbols. Positions are assigned to
    /// their corresponding chunks. Set `only_erasures` to skip searching for
    /// additional errors and repair only the supplied erasures.
    ///
    /// Beyond the correction bound, decoding can fail or return a wrong message
    /// whose codewords still pass the syndrome check.
    #[allow(clippy::useless_conversion)]
    #[pyo3(signature = (data, erase_pos=None, only_erasures=false))]
    fn decode(&self,
              data          : &[u8],
              erase_pos     : Option<Vec<usize>>,
              only_erasures : bool
              ) -> PyResult<(Vec<u8>, Vec<u8>)> {

        self.ctx.decode_stream(data, erase_pos.as_deref(), only_erasures).map_err(rs_err_to_py)
    }

    /// Check a message-plus-ECC stream, returning one boolean per codeword chunk.
    ///
    /// True means the chunk has all-zero syndromes. A corrupted stream can
    /// become another valid codeword, so this does not establish message identity.
    #[allow(clippy::useless_conversion)]
    fn check(&self, data: &[u8]) -> PyResult<Vec<bool>> {

        self.ctx.check_stream(data).map_err(rs_err_to_py)
    }

    /// Return the number of ECC symbols appended to each message chunk.
    #[getter]
    fn nsym(&self) -> PyResult<usize> {
        Ok(self.ctx.nsym)
    }

    /// Return the maximum length of a codeword chunk, including its ECC symbols.
    #[getter]
    fn nsize(&self) -> PyResult<usize> {
        Ok(self.ctx.nsize)
    }
}


/// Register the native Reed-Solomon codec in the Python extension module.
#[pymodule]
fn reed_solomon(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<RSCodec>()?;

    Ok(())
}
