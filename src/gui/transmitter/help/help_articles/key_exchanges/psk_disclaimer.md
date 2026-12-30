# PSK Overview

Pre-Shared Keys (PSKs) are an expert feature and using them requires following instructions to the letter. You and your contact must read the PSK related articles beforehand to know what you are getting into.


## What are the benefits of PSKs?

### Stronger notion of post-quantum security:

This gets technical but we assume if you care about PSKs you do not mind that.

TFC's ML-KEM-1024 hybrid key exchange assumes that the relatively new post-quantum component is safe against classical and quantum attacks. In case it turns out there's a classical attack against ML-KEM-1024, the X448 component will still provide protection until large enough quantum computers can break it with the so-called Shor's algorithm. The timeline of quantum computers is unpredictable. Current estimates of when Cryptographically Relevant Quantum Computers (CRQCs) appear range from 2030s to 2040s. But there is also some skepticism on whether there are unsurpassable obstacles in engineering or at more fundamental level, that prevent building CRQCs.

To maximize post-quantum security, TFC provides the option to use Pre-Shared Keys in place of ML-KEM-1024. The best-known generic quantum attack against symmetric keys uses Grover's algorithm. Grover requires `Θ(√N)` iterations, where `N` is the number of possible keys, meaning TFC's 256-bit PSKs have approximately 128 bits of security against quantum key search.

At `Θ(√N)` i.e. at the Grover-reduced 128-bit search complexity, assuming 10 billion Grover iterations per second, the attack would take about `8.5×10^20` years. Thus the 128-bit security margin against Grover is more than enough.

With the introduction of ML-KEM-1024, PSKs are no longer strictly necessary to obtain post-quantum security security in TFC, but
  - If you can't take the risk that the ML-KEM-1024 has an undiscovered weakness,
  - If you know and trust your contact, and you know meeting them is safe, and
  - If you and your contact are willing to jump through hoops and obtain additional hardware,

PSKs may be more secure option for you.

### Less typing

By using PSKs, your are spared from the daunting task of typing the MLKEM1024-X448 keys. Typing a single public key requires about 20 minutes of concentrated work. If you intend to meet with the contact anyway to compare the public key fingerprints to maximize trust in authenticity of the public keys, exchanging PSKs can require less total effort.

Note that the recommended method for exchanging PSKs are the ciphertext **printouts**, which means you wont' get rid of all typing. But, the amount of typing is only 10% of that of the hybrid key (260 vs 2600 symbols), which should save you about save about 16 minutes of typing effort, and the 2 minutes of typing is cognitively much less taxing.


## What are the downsides of PSKs?

### Fetching The PSK Can Be Dangerous


>[!Warning]
>**Meeting** the contact is not always safe or even possible due to distance and cost of travel. Exercise caution and **NEVER** agree to meet strangers.

>[!Warning]
>**Dead drops** may sound safer especially if they're in a public place, but a malicious or compromised contact can lead to the adversary monitoring the dead drop. History has many examples of spies getting arrested, and consequently expelled or even executed, for visiting a dead drop. Malicious contact could also be monitoring the spot.


### Using PSK requires purchasing additional hardware

TFC has two ways to exchange PSKs:

#### 1. **PSK Printouts** (strongly preferred):

This requires both you and your contact purchase an inkjet/laser printer that is dedicated for Source Computer to print the encrypted PSKs. This option is strongly preferred as
  - There's smaller attack surface from the side of the contact (more about that below)
  - You can reuse the printer as long as you can buy ink for it, and
  - You can also print public key fingerprints for verification over a face-to-face meeting.

#### 2. **Thumb drives**:

This requires both you and your contact purchase
  - Two cheap, brand new thumb drives from sealed packaging per key exchange with a contact. You can not reuse the thumb drives.
  - A fourth, air-gapped computer dedicated for the purpose of moving contact's PSK file to your trusted thumb drive.
    This computer can be a potato-tier laptop bought anonymously from a yard sale; If it can boot Tails from DVD, it's fine.

As both approaches require both to make additional investments, make sure you both agree on the PSK exchange medium beforehand.


### The hardware introduces different attack surface

Here we'll cover the worse option first:

**Thumb drives (worse option)**

If your contact is malicious, it is possible they give you a thumb drive that contains

1. Malware that uses the Destination Computer's internal hardware, or the thumb drive itself as a covert cellular modem that steals keys from your Destination computer. Attack similar to this has been pulled off with in Oct. 2026 when the `Ledger Nano X wallets` exfiltrated the users' cryptocurrency wallet private keys, over a covert cellular modem.

2. A USB killer device that destroys Destination Computer with a high voltage electric shock.

Because of this, the contact's PSK must be moved to a second thumb drive that you have purchased yourself using the fourth air-gapped computer described above, and that's used exclusively for this purpose. This way if you encounter such malicious hardware, the cellular modem doesn't have data to exfiltrate, and the USB killer won't fry your Destination Computer.

>[!caution]
>Accidentally connecting the contact's PSK thumb drive to your Source Computer instead of your Destination Computer requires you to assume your Source Computer is now infected. The malware on it might then sneak the encryption keys to the Networked Computer through the data diode without you noticing.<br/><br/>
><span style="color: red; font-weight: bold">INFECTED SOURCE COMPUTER DESTROYS YOUR ENDPOINT SECURITY!</span><br/><br/>
>What makes this worse, is, it's more of a question of when it happens, than if it happens. The very least you should do, is cover all USB ports of the Source Computer with tape that you remove only when you're creating a PSK. This ensures you only plug in USB devices with conscious intent after a bit of effort to remove the tape, as opposed to just plugging something in when you're distracted or spaced out.

**PSK printouts (safer option)**

You can significantly reduce the attack surface that can compromise your Destination Computer by using the PSK printouts. However, you and your contact need to make sure the printout is not captured by the adversary through visual collection.

Many printers are also bundled with wireless connectivity these days, making it harder to prevent remote access that could leak what you print. Thus, the printer must be USB-only, with no option for wireless connectivity. If present, the wireless modules (WiFi **and** Bluetooth) must be removed from the printer's main board.

Some printers have been documented to stop functioning if wireless module is removed. Other printers like the OpenPrinter will require desoldering a capacitor from the Raspberry Pi Zero W SoC controller to cut connection to its PCB-traced, ProAnt Niche antenna. Providing per-printer instructions is out of scope for project like TFC.

It may be a good idea to look for an older, USB-only printer from a random yard sale or flea market. Just make sure you can still buy ink for it.

What's printed on paper is the same data that would be on the thumb drive: The encrypted PSK. Thus, if the attacker can guess or brute-force your password, they will be able to decrypt the messages sent by the TFC user who printed that PSK.

Aim to use use strong passwords and preferably one generated by Transmitter Program.


---

Before proceeding, read **PSK Exchange** in Transmitter Help and the import
instructions for your chosen medium, **PSK Import (Printouts)** or
**PSK Import (Thumb Drive)**.
