# MNZ-1996-SHIELD — Attack Catalog (reference)

The full attack taxonomy we work against, preserved in full. THREAT-MODEL.md
maps these to **Resist / Detect / Out-of-scope**; this file is the complete
reference list so nothing is lost. An individual attack is one part of a larger
intrusion — see the lifecycle at the end.

> No system stops every item here. Shield's promise is bounded and provable
> (GOALS.md), not total.

## 1. Network
DoS · DDoS · SYN flood · UDP flood · DNS amplification · DNS poisoning · DNS
hijacking · DNS tunneling · ARP spoofing · IP spoofing · MAC spoofing · MITM ·
on-path · replay · session hijacking · TCP reset · routing attacks · BGP
hijacking · evil twin · Wi-Fi deauth · rogue AP · sniffing · VLAN hopping ·
DHCP spoofing · wireless jamming

## 2. Web application
SQLi · NoSQL injection · OS command injection · LDAP injection · XPath
injection · XSS (stored/reflected/DOM) · CSRF · SSRF · XXE · path traversal ·
LFI · RFI · file-upload abuse · IDOR · broken access control · auth bypass ·
HTTP request smuggling · response splitting · open redirect · clickjacking ·
prototype pollution · deserialization · race condition · business-logic abuse ·
API parameter tampering · GraphQL abuse · cache poisoning · cache deception ·
mass assignment

## 3. Authentication & identity
brute force · dictionary · password spraying · credential stuffing · password
reuse · password cracking · rainbow table · phishing credential theft · MFA
fatigue · MFA bypass · SIM swap · OTP interception · session fixation · session
hijacking · cookie theft · token theft · JWT manipulation · OAuth abuse · OIDC
misconfig · SAML attacks · Kerberos attacks · pass-the-hash · pass-the-ticket ·
golden ticket · silver ticket · privilege escalation · privilege abuse · account
takeover · dormant-account takeover · identity impersonation · account
enumeration · password-reset abuse · recovery-mechanism abuse · rogue admin
creation · excessive privilege · auth downgrade · insider-assisted compromise

## 4. Malware
virus · worm · trojan · ransomware · spyware · adware · rootkit · bootkit ·
keylogger · RAT · backdoor · fileless · wiper · botnet · cryptojacking · banking
malware · infostealer · logic bomb · polymorphic · metamorphic · dropper ·
downloader · boot-level · mobile · browser

## 5. Endpoint & OS
RCE · LPE · kernel exploitation · zero-day · known-vuln exploitation · memory
corruption · buffer/stack/heap overflow · use-after-free · double-free · integer
overflow · format-string · race-condition exploitation · DLL hijacking/injection
· process injection/hollowing · dynamic-library abuse · side-loading · malicious
driver · driver exploitation · boot manipulation · Secure Boot bypass ·
UEFI/BIOS compromise · firmware implants · root persistence · registry
manipulation · scheduled-task abuse · service exploitation · file-permission
abuse · env-var abuse · living-off-the-land · AV tampering · EDR evasion ·
telemetry manipulation

## 6. Social engineering
phishing · spear phishing · whaling · BEC · CEO fraud · clone phishing ·
smishing · vishing · quishing · pharming · pretexting · baiting · quid pro quo ·
scareware · fake tech support · impersonation · help-desk manipulation ·
watering-hole · malicious job ads · fake recruitment · fake update prompts ·
romance scams · invoice fraud · payment-redirection fraud · deepfake voice ·
deepfake video · AI-generated phishing · business-relationship impersonation ·
physical SE · tailgating · shoulder surfing · dumpster diving

## 7. Cloud
account takeover · credential theft · misconfigured storage · public bucket ·
privilege escalation · insecure IAM · metadata-service abuse · serverless
exploitation · container escape · K8s API abuse · exposed mgmt interfaces · API
abuse · resource hijacking · cross-account abuse · cryptojacking · snapshot
exposure · backup compromise · logging tampering · workload impersonation ·
insecure secrets mgmt · control-plane compromise · shadow IT · multi-tenant
isolation failure · data-residency abuse · cloud DoS · cloud supply-chain

## 8. Database & data
injection · unauthorized access · privilege escalation · credential theft ·
exfiltration · corruption · unauthorized modification · deletion · tampering ·
poisoning · leakage · sensitive-data exposure · backup theft/destruction ·
replication abuse · transaction manipulation · DB DoS · metadata extraction ·
inference · re-identification · insider theft · bulk export · log manipulation ·
integrity/availability/privacy attacks · shadow DB

## 9. Supply chain
dependency confusion · typosquatting · malicious package injection · maintainer-
account compromise · malicious updates · repo compromise (source/package) ·
CI/CD compromise · build-system compromise · compiler compromise · artifact
tampering · malicious update distribution · signed-update abuse · signing-key
compromise · CA compromise · dev-workstation compromise · IDE-extension
compromise · registry compromise · container-image poisoning · base-image
compromise · third-party vendor · hardware/firmware supply chain · OSS
dependency vuln · provenance forgery · SBOM manipulation · reproducible-build
failure exploitation

## 10. Cryptographic
brute-force key search · birthday · collision · preimage · second-preimage ·
chosen/known/chosen-ciphertext · padding oracle · downgrade · weak RNG · nonce
reuse · key reuse · side-channel · timing · power analysis · EM analysis · fault
injection · cache attack · Rowhammer · meet-in-the-middle · differential ·
linear · algebraic · related-key · chosen-prefix collision · quantum search ·
Shor's algorithm
> Most relevant to MNZ-1996-HASH: collision, preimage, second-preimage,
> differential, linear, rotational, algebraic, related-key, side-channel.

## 11. AI / ML
prompt injection · indirect prompt injection · jailbreak · system-prompt
extraction · training/fine-tuning/model poisoning · model backdoor · adversarial
examples · evasion · model extraction/stealing · model inversion · membership
inference · memorization exploitation · RAG poisoning · vector-DB poisoning ·
embedding manipulation · context-window manipulation · tool-call injection ·
agent hijacking · unauthorized tool invocation · AI privilege escalation ·
AI-generated phishing/malware · deepfake impersonation · synthetic identity ·
model DoS · resource exhaustion · inference manipulation · reward hacking · goal
hijacking · multi-agent collusion · autonomous-agent misuse · AI-generated false
evidence · automated alert manipulation · false-positive flooding · AI log
poisoning

## 12. Insider
privilege abuse · unauthorized access · exfiltration · IP theft · log
deletion/alteration · evidence destruction · unauthorized account creation ·
policy manipulation · credential sharing · sabotage · insider ransomware ·
backdoor install · unauthorized software · config tampering · backup destruction
· unauthorized exports · deliberate disruption · collusion · malicious admin ·
emergency-privilege abuse · deliberate incident concealment

## 13. Mobile & IoT
malicious/fake apps · mobile banking malware · SMS interception · mobile
phishing · SIM swap · mobile OS exploitation · app-permission abuse · insecure
local storage · insecure mobile API · rooting/jailbreak abuse · mobile spyware ·
mobile session theft · IoT default passwords · weak device auth · firmware
exploitation · insecure update · device impersonation · botnet enrollment · IoT
protocol exploitation · physical tampering · sensor spoofing · insecure wireless
· device DoS · insecure provisioning

## 14. Container / virtualization / orchestration
container escape · privileged-container abuse · Docker-socket exposure · K8s
privilege escalation · K8s secret theft · RBAC abuse · insecure admission
controller · malicious image · namespace-isolation bypass · hypervisor
exploitation · VM escape · snapshot theft · image poisoning · insecure
orchestration · registry compromise · control-plane compromise · insecure
service mesh · workload-identity abuse

## 15. Blockchain & Web3
51% · Sybil · eclipse · selfish mining · double-spend · tx replay · front-running
· sandwich · MEV · flash-loan · reentrancy · integer over/underflow · access-
control vuln · unchecked external call · oracle manipulation · price-feed
manipulation · governance attack · private-key theft · wallet draining · seed-
phrase theft · signature replay · malicious token approval · rug pull · bridge
exploitation · cross-chain message forgery · validator compromise · consensus
manipulation · malicious RPC · spam · NFT-marketplace manipulation · contract DoS
· weak randomness · upgradeability abuse · proxy storage collision

## 16. Physical & hardware
device theft · server-room intrusion · hardware tampering · malicious USB · evil
maid · hardware key extraction · cold-boot · DMA · JTAG · debug-interface abuse ·
firmware modification · hardware implant · power interruption · physical
destruction · cable tapping · shoulder surfing · environmental manipulation ·
fault injection · supply-chain substitution

## 17. OT & critical infrastructure
SCADA compromise · PLC manipulation · industrial-protocol exploitation ·
industrial-network intrusion · HMI compromise · sensor spoofing · actuator
manipulation · industrial ransomware · safety-system manipulation · OT DoS ·
remote-maintenance compromise · industrial firmware compromise · BMS compromise
· power-grid control attacks · water-treatment compromise · industrial data
manipulation · physical-process disruption
> MNZ-1996 is **passive monitoring only** here, long-term — never actuates OT.

## 18. APT & campaigns
APT · targeted intrusion · multi-stage intrusion · LotL campaign · watering-hole
campaign · supply-chain campaign · cyber espionage · cyber sabotage ·
credential-based intrusion · lateral movement · persistence · defense evasion ·
C2 · data staging · exfiltration · ransomware campaign · double/triple extortion
· wiper campaign · botnet campaign · insider-assisted intrusion · long-term
covert access

## 19. Attacks on logging / monitoring / security platforms
**Shield's core responsibility — see THREAT-MODEL §19 for defenses.**
log deletion/modification/injection/forgery/truncation/replay · event-sequence
manipulation · timestamp manipulation · clock-sync attacks · telemetry
suppression · agent termination · agent impersonation · fake heartbeat · alert
suppression · alert flooding · detection-rule manipulation · SIEM compromise ·
EDR tampering · monitoring blind spots · audit-DB compromise · evidence
substitution · checkpoint forgery · Merkle-proof manipulation · split-view ·
witness compromise · signing-key theft · signing-service compromise · policy-repo
compromise · policy rollback · unauthorized policy modification · executor
compromise · dashboard compromise · offline-verifier compromise · security-update
compromise

## 20. Emerging & specialized
adversarial ML · autonomous-agent exploitation · quantum-assisted cryptanalysis ·
cross-domain · browser-in-the-browser · fileless · memory-only · cross-tenant ·
microarchitectural · speculative execution · Spectre/Meltdown/transient ·
Rowhammer-class · TOCTOU · desynchronization · protocol confusion · parser
differential · serialization confusion · Unicode normalization · homograph ·
cache timing · resource exhaustion · algorithmic-complexity · denial-of-wallet ·
privacy inference · metadata correlation · cross-site leaks · browser
fingerprinting abuse

## 21. Attack lifecycle (MITRE ATT&CK)
reconnaissance → initial access → execution → persistence → privilege escalation
→ defense evasion → credential access → discovery → lateral movement →
collection → exfiltration → impact.
Shield maps detections to ATT&CK tactics/techniques. Reference: MITRE ATT&CK.
