# <img src="assets/tfc.png" width="28" align="absmiddle" alt=""> Tinfoil Chat

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Python 3.13|3.14](https://img.shields.io/badge/Python-3.13%20%7C%203.14-blue)](https://python.org)
[![Unit tests](https://img.shields.io/github/check-runs/maqp/tfc/master?nameFilter=Unit%20tests&label=Unit%20tests&color=blue)](https://github.com/maqp/tfc/actions/workflows/ci.yml)
[![Unit test coverage](https://raw.githubusercontent.com/maqp/tfc/coverage-badge/coverage.svg)](https://github.com/maqp/tfc/actions/workflows/ci.yml)
[![Strict mypy](https://img.shields.io/github/check-runs/maqp/tfc/master?nameFilter=Strict%20mypy&label=Mypy%20%28strict%29&color=blue)](https://github.com/maqp/tfc/actions/workflows/ci.yml)

Tinfoil Chat (TFC) is a content and metadata private [FOSS](https://en.wikipedia.org/wiki/Free_software)+[FHD](https://en.wikipedia.org/wiki/Open-source_hardware) [peer-to-peer](https://en.wikipedia.org/wiki/Peer-to-peer) messaging system that relies on a hardware-isolated architecture to protect users from
[passive collection](https://en.wikipedia.org/wiki/Upstream_collection) including [HNDL](https://en.wikipedia.org/wiki/Harvest_now,_decrypt_later) attacks, 
[MITM attacks](https://en.wikipedia.org/wiki/Man-in-the-middle_attack) and most importantly, 
[remote key exfiltration](https://en.wikipedia.org/wiki/Data_exfiltration).

TFC is designed for people whose threat models include organized crime groups and nation state hackers, who [now aided by AI](https://www.schneier.com/blog/archives/2026/02/llms-are-getting-a-lot-better-and-faster-at-finding-and-exploiting-zero-days.html), bypass end-to-end encryption of traditional secure messaging apps by hacking the endpoint. Protecting against such threats has been TFC's primary goal since its first design draft in 2012.

![setup_mockup.jpg](https://raw.githubusercontent.com/wiki/maqp/tfc/images/readme/setup_mockup.jpg)

## State-of-the-art post-quantum cryptography

TFC uses [XChaCha20](https://cr.yp.to/chacha/chacha-20080128.pdf)-[Poly1305](https://cr.yp.to/mac/poly1305-20050329.pdf) always-on [end-to-end encryption](https://en.wikipedia.org/wiki/End-to-end_encryption) with [offline-deniable authentication](https://en.wikipedia.org/wiki/Deniable_encryption#Deniable_authentication) to protect all messages and files sent to individual recipients and groups. The symmetric keys are either [pre-shared](https://en.wikipedia.org/wiki/Pre-shared_key), or exchanged using [ML-KEM-1024](https://pq-crystals.org/kyber/index.shtml)-[X448](https://eprint.iacr.org/2015/625.pdf), the base-10 [fingerprints](https://en.wikipedia.org/wiki/Public_key_fingerprint) of which are verified via an out-of-band channel. TFC provides per-message [forward secrecy](https://en.wikipedia.org/wiki/Forward_secrecy) with [BLAKE2b](https://blake2.net/blake2.pdf) based [hash ratchet](https://www.youtube.com/watch?v=9sO2qdTci-s#t=1m34s). All persistent user data is encrypted locally using XChaCha20-Poly1305, the key of which is derived from password and salt using [Argon2id](https://raw.githubusercontent.com/P-H-C/phc-winner-argon2/master/argon2-specs.pdf), the parameters of which are automatically tuned according to best practices. Key generation of TFC relies on Linux kernel's [getrandom()](https://manpages.debian.org/testing/manpages-dev/getrandom.2.en.html), a syscall for its ChaCha20 based [CSPRNG](https://en.wikipedia.org/wiki/Cryptographically_secure_pseudorandom_number_generator).


## Metadata-privacy by design

TFC routes all communication exclusively through the [Tor](https://support.torproject.org/about-tor/introduction/what-is-tor/) anonymity network. It uses the [Tor Onion Services](https://support.torproject.org/tor-browser/features/onion-services/) to enable P2P communication that never exits the [global Tor network](https://tormap.org/#lat=26.667&lng=29.531&zoom=3). This makes it hard for the users to accidentally deanonymize themselves. It also means that unlike (de)centralized messengers, there's no third party server with access to user metadata such as who is talking to whom, when, and how much. The network architecture means TFC runs exclusively on the user's devices. There are no ads or tracking, and it collects no data whatsoever about the user. All data is always encrypted with keys the user controls, and the databases never leave the user's device.

Using Onion Services also means no account registration is needed. Instead, the user can have an arbitrary number of TFC profiles, each of which is a separate Onion Service. By knowing the Onion Address of a profile, e.g. `4sci35xrhp2d45gbm3qpta7ogfedonuw2mucmc36jxemucd7fmgzj3ad`, a contact can send the user a contact request and talk to them without ever learning their real life identity, IP-address, or geolocation. 

The profiles add flexibility and unlinkability for online identities. By default users have different profile for each contact, which provides profile-unlinkability and full control over online status visibility. Users can also use reuse a profile for a peer-network for shared identity and group chats.

Protected geolocation makes physical attacks very difficult because the attacker doesn't know where the device is located on the planet. At the same time it makes the communication censorship resistant: Blocking TFC requires blocking Tor categorically, nation-wide.

TFC routes incoming and outgoing traffic through separate Tor circuits. This limits the ability of intermediate relay operators who identify TFC traffic to determine total communication volume or correlate outgoing messages with incoming replies.

TFC also features an optional traffic masking mode that hides the type, quantity, and schedule of communication, even if the network facing device of the user is hacked. To provide even further metadata protection from hackers, the Internet-facing part of TFC can be run on [Tails](https://tails.net/), a privacy and anonymity focused operating system that contains no personal files of the user (which makes it hard to deduce to whom the endpoint belongs to), and that provides [an additional layer of protection](https://github.com/Whonix/onion-grater) to ensure anonymity.


## First messaging system with endpoint security

TFC is designed to be used in hardware configuration that provides strong [endpoint security](https://en.wikipedia.org/wiki/Endpoint_security). This configuration uses three computers per endpoint: Encryption and decryption processes are separated from each other onto two isolated computers, the Source Computer, and the Destination Computer. These two devices are dedicated for TFC. This split [TCB](https://en.wikipedia.org/wiki/Trusted_computing_base) interacts with the network via the user's daily computer, called the Networked Computer.

In TFC data moves from the Source Computer to the Networked Computer, and from the Networked Computer to the Destination Computer, unidirectionally. The unidirectionality of data flow is enforced, as the data is passed from one device to another only through a free hardware design [data diode](https://en.wikipedia.org/wiki/Unidirectional_network), that is connected to the three computers using one serial USB-cable per device. The Source and Destination Computers are not connected to the Internet, or to any device other than the data diode.

![data_diode_pcb.jpg](https://raw.githubusercontent.com/wiki/maqp/tfc/images/shared/data_diode_pcb.jpg)


Optical repeater inside the [optocouplers](https://en.wikipedia.org/wiki/Opto-isolator) of the data diode enforce direction of data transmission with the fundamental laws of physics. This protection is so strong, the certified implementations of data diodes are typically found in critical infrastructure protection and government networks where the classification level of data varies between systems. A data diode might e.g. allow access to a nuclear power plant's safety system readings \[[1](https://www-pub.iaea.org/MTCD/Publications/PDF/PUB1921_web.pdf#page=142)], while at the same time preventing attackers from exploiting these critical systems. An alternative use case is to allow importing data from less secure systems to ones that contain classified documents that must be protected from exfiltration \[[2](https://csrc.nist.gov/CSRC/media/Projects/risk-management/800-53%20Downloads/800-53r5/SP_800-53_v5_1-derived-OSCAL.pdf#page=32)].

In TFC the hardware data diode ensures that neither of the TCB-halves can be accessed bidirectionally. Since the protection relies on physical limitations of the hardware's capabilities, no piece of malware, not even a [zero-day exploit](https://en.wikipedia.org/wiki/Zero-day_vulnerability#Exploits) can bypass the security provided by the data diode.

To maximize reliability of data transfer, TFC supports temporal and spatial redundancy across arbitrary number of concurrent data diodes, [repetition codes](https://en.wikipedia.org/wiki/Repetition_code) paired with [Reed-Solomon](https://en.wikipedia.org/wiki/Reed%E2%80%93Solomon_error_correction) error correction, and manual resends of outbound traffic.


## How it works
With the hardware in place, all that's left for the users to do is launch the device specific TFC program on each computer.

![system_overview.jpg](https://raw.githubusercontent.com/wiki/maqp/tfc/images/readme/system_overview.jpg)

In the illustration above, Alice enters messages and commands to Transmitter Program running on her Source Computer. The Transmitter Program encrypts and signs plaintext data and relays the ciphertexts from Source Computer to her Networked Computer through the data diode.

Relay Program on Alice's Networked Computer relays commands and copies of outgoing messages to her Destination Computer via the data diode. Receiver Program on Alice's Destination Computer authenticates, decrypts and processes the received message/command.

Alice's Relay Program shares messages and files to Bob over a Tor Onion Service. The web client of Bob's Relay Program fetches the ciphertext from Alice's Onion Service and forwards it to his Destination Computer through his data diode. Bob's Receiver Program then authenticates, decrypts and processes the received message/file.

When Bob responds, he will type his message to the Transmitter Program on his Source Computer, and after a mirrored process, Alice reads the message from the Receiver Program on her Destination Computer. All this happens seamlessly and automatically.


## Why keys and plaintexts cannot be exfiltrated

The architecture described above simultaneously utilizes both [the classical and the alternative data diode models](https://en.wikipedia.org/wiki/Unidirectional_network#Usage) to enable bidirectional communication between two users, while at the same time providing hardware enforced endpoint security: 

1. The Destination Computer uses the classical data diode model. This means it can receive data from the insecure Networked Computer, but is unable to send data back to the Networked Computer. The Receiver Program is designed to function under these constraints. Even though the Receiver Program authenticates and validates all incoming data, it is not ruled out that malware could still infiltrate the Destination Computer. In the event that would happen, the malware would be unable to exfiltrate sensitive keys or plaintexts back to the Networked Computer, as the data diode prevents all outbound traffic.

2. The Source Computer uses the alternative data diode model. This means Transmitter Program can output encrypted data to the insecure Networked Computer without having to worry about being compromised. The data diode lacks the hardware that would allow transmission of data to the Source Computer, which protects the Source Computer from all remote attacks. The Transmitter Program is also designed to work under the data flow constraints introduced by the data diode; Public keys are typed manually once per contact and they last virtually forever.

3. The Networked Computer is operated under the assumption it can be compromised by a remote attacker: All sensitive data that passes through the Relay Program is protected by [authenticated encryption](https://en.wikipedia.org/wiki/Authenticated_encryption) with no exceptions. Since the attacker is unable to exfiltrate decryption keys from the Source or Destination Computer, the ciphertexts obtained from Networked Computer are of no value to the attacker. 

![exfiltration_security.jpg](https://raw.githubusercontent.com/wiki/maqp/tfc/images/readme/exfiltration_security.jpg)

## Qubes-isolated intermediate solution

For some users the [APTs](https://en.wikipedia.org/wiki/Advanced_persistent_threat) of the modern world are not part of the threat model, and for others, the requirement of having to build the data diode by themselves is a deal-breaker. Yet, for all of them, storing private keys on a networked device is still a security risk.

To meet these users' needs, TFC can also be run in three dedicated [Qubes](https://www.qubes-os.org/) virtual machines. With the Qubes configuration, the isolation is provided by the [Xen hypervisor](https://xenproject.org/), and the unidirectionality of data flow between the VMs is enforced with Qubes' [qrexec framework](https://doc.qubes-os.org/en/latest/developer/services/qrexec.html). This intermediate isolation mechanism runs on a single computer which means no hardware data diode is needed. The Qubes configuration eliminates key typing problem with the [secure inter-qube clipboard](https://doc.qubes-os.org/en/latest/user/how-to-guides/how-to-copy-and-paste-text.html#how-to-copy-and-paste-text). TFC also integrates with Qubes OS, allowing received attachments to be opened directly in disposable VMs.


## Runs also on your daily driver

TFC can also be run on a daily Linux OS (see compatibility below). This Local Testing configuration  allows you and your contacts to try or use TFC without dedicated hardware or Qubes OS. Even without hardware or hypervisor-based isolation, the Local Testing configuration retains TFC's unidirectional communication between processes. This provides limited protection against application-level exploits that cannot bypass process boundaries. As the [comparison table](https://github.com/maqp/tfc/wiki/18_other_3_comparison_table) shows, even without strong endpoint security, TFC's other security properties are at least on-par with well-established metadata-resistant messaging apps such as Cwtch, Briar, and Ricochet Refresh.


## Supported Operating Systems

#### Source/Destination Computer
- Arch Linux and its derivatives
- Debian and its derivatives
- Fedora / CentOS
- Qubes OS (Debian VM)

#### Networked Computer
- Arch Linux and its derivatives
- Debian and its derivatives
- Fedora / CentOS 
- Qubes OS (Debian VM)
- Tails OS

For full list of tested distros see [platform support](https://github.com/maqp/tfc/wiki/18_other_2_platform_support).


### Features

**Communication**
* [x] 1:1 and group chats
* [x] Message editing, deletion, scheduling, whispering, search, and forwarding
* [x] Cached outgoing messages that await both to get online
* [x] File transfer with or without traffic masking
* [x] Messages take priority over files during traffic masking
* [x] Qubes integration for opening received files in disposable VMs

**UX**
* [x] Pinnable and re-orderable profiles/conversations
* [x] Profile online scheduling
* [x] Contact sharing
* [x] Real-time visual feedback for manually typed long public values
* [x] View group memberships as graph or list on Relay
* [x] View onion circuits between you and contacts on Relay
* [x] Emoji browser with bookmarks
* [x] 16 million+ accent color options
* [x] Message log export
* [x] Export non-sensitive files from Source Computer to Networker
* [x] Import files from Networker to Destination Computer
* [x] Pass files from Source Computer to Destination Computer securely
* [x] Reed-Solomon error correction over temporal and spatial replicas to improve data diode reliability 
* [x] Optional manual retransfer of outbound packets to maximize reliability  

**Security** (besides what was said above)
* [x] Fingerprint verification method trust slider with 12 levels
* [x] Printable fingerprints for face-to-face verification
* [x] PSK exchange over printouts or over thumb drives
* [x] Manual rekeying of existing contacts to limit the cryptoperiod and recover from key compromise due to user error)
* [x] Contact blocking and removal
* [x] Profile migration allows moving contacts to new profile if the account leaks
* [x] Full user/contact accounts aren't exposed on GUI to prevent stream sniping
* [x] All sensitive data including contact nicknames stay on Transmitter and Receiver Program
* [x] Relay-to-relay cover traffic by default reduces TFC's traffic fingerprint
* [x] Self-destructing messages and request-no-log messages
* [x] Abuse protection: Settings to not respect incoming no-log / message deletion requests
* [x] Message edit history
* [x] Message logging is off-by-default
* [x] Optional message log size masking for traffic masking
* [x] Database padding that hides number of profiles, contacts, groups, and their members from physical attackers
* [x] File transfer is disabled by default
* [x] Zip-bomb protection for incoming files and messages
* [x] Built-in passphrase generator 
* [x] Adjustable access controls for nearly every functionality
* [x] Screen lock with timer
* [x] On-screen keyboards with randomization and contrast support
* [x] Text contrast adjustment
* [x] Wipe command
* [x] Built-in OPSEC manual
* [ ] Post-quantum release signing ([blocked upstream](https://datatracker.ietf.org/doc/rfc9980/))


### More information (TFC-wiki)

[Wiki home](https://github.com/maqp/tfc/wiki/Home)<br/>
[FAQ](https://github.com/maqp/tfc/wiki/18_other_1_faq)<br/>
[Comparison table](https://github.com/maqp/tfc/wiki/18_other_3_comparison_table)

[**Threat Model**](https://github.com/maqp/tfc/wiki/0_threat_model_1_overview)<br/>
&nbsp;&nbsp;&nbsp;&nbsp;• [What TFC Protects From](https://github.com/maqp/tfc/wiki/0_threat_model_2_protections)<br/>
&nbsp;&nbsp;&nbsp;&nbsp;• [Attacks Against TFC](https://github.com/maqp/tfc/wiki/0_threat_model_3_attacks)<br/>

[**Security Design**](https://github.com/maqp/tfc/wiki/15_security_design_1_security_design)

**Hardware Data Diode**<br/>
&nbsp;&nbsp;&nbsp;&nbsp;• [Breadboard version](https://github.com/maqp/tfc/wiki/16_data_diode_building_1_breadboard)<br/>
&nbsp;&nbsp;&nbsp;&nbsp;• [Perfboard version](https://github.com/maqp/tfc/wiki/16_data_diode_building_2_perfboard)<br/>
&nbsp;&nbsp;&nbsp;&nbsp;• [PCB version](https://github.com/maqp/tfc/wiki/16_data_diode_building_3_pcb)

**Installation**<br/>
&nbsp;&nbsp;&nbsp;&nbsp;• [Platform support](https://github.com/maqp/tfc/wiki/18_other_2_platform_support)<br/>
&nbsp;&nbsp;&nbsp;&nbsp;• [Hardware-isolated configuration](https://github.com/maqp/tfc/wiki/17_installation_2_hw_isolated)<br/>
&nbsp;&nbsp;&nbsp;&nbsp;• [Qubes-isolated configuration](https://github.com/maqp/tfc/wiki/17_installation_3_qubes_isolated)<br/>
&nbsp;&nbsp;&nbsp;&nbsp;• [Local Testing configuration](https://github.com/maqp/tfc/wiki/17_installation_4_local_testing)<br/>

[**How to use**](https://github.com/maqp/tfc/wiki/How-to-use)

[Update Log](https://github.com/maqp/tfc/wiki/18_other_4_update_log)
