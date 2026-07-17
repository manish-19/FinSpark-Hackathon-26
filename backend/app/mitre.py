"""Local MITRE ATT&CK knowledge slice.

We deliberately embed the technique subset we map to instead of calling a paid
threat-intel API. This is the same data the (optional) Neo4j knowledge graph
would be seeded with — kept local so the demo runs fully offline.
"""
from __future__ import annotations

from .models import MitreTechnique

TECHNIQUES: dict[str, MitreTechnique] = {
    t.id: t
    for t in [
        MitreTechnique(id="T1557", name="Adversary-in-the-Middle", tactic="Collection",
                       url="https://attack.mitre.org/techniques/T1557/"),
        MitreTechnique(id="T1189", name="Drive-by Compromise", tactic="Initial Access",
                       url="https://attack.mitre.org/techniques/T1189/"),
        MitreTechnique(id="T1059", name="Command and Scripting Interpreter", tactic="Execution",
                       url="https://attack.mitre.org/techniques/T1059/"),
        MitreTechnique(id="T1539", name="Steal Web Session Cookie", tactic="Credential Access",
                       url="https://attack.mitre.org/techniques/T1539/"),
        MitreTechnique(id="T1592", name="Gather Victim Host Information", tactic="Reconnaissance",
                       url="https://attack.mitre.org/techniques/T1592/"),
        MitreTechnique(id="T1190", name="Exploit Public-Facing Application", tactic="Initial Access",
                       url="https://attack.mitre.org/techniques/T1190/"),
        MitreTechnique(id="T1600", name="Weaken Encryption", tactic="Defense Evasion",
                       url="https://attack.mitre.org/techniques/T1600/"),
        MitreTechnique(id="T1608", name="Stage Capabilities", tactic="Resource Development",
                       url="https://attack.mitre.org/techniques/T1608/"),
        MitreTechnique(id="T1211", name="Exploitation for Defense Evasion", tactic="Defense Evasion",
                       url="https://attack.mitre.org/techniques/T1211/"),
        MitreTechnique(id="T1499", name="Endpoint Denial of Service", tactic="Impact",
                       url="https://attack.mitre.org/techniques/T1499/"),
        MitreTechnique(id="T1486", name="Data Encrypted for Impact (Ransomware)", tactic="Impact",
                       url="https://attack.mitre.org/techniques/T1486/"),
        MitreTechnique(id="T1490", name="Inhibit System Recovery", tactic="Impact",
                       url="https://attack.mitre.org/techniques/T1490/"),
        MitreTechnique(id="T1003", name="OS Credential Dumping", tactic="Credential Access",
                       url="https://attack.mitre.org/techniques/T1003/"),
        MitreTechnique(id="T1114", name="Email Collection", tactic="Collection",
                       url="https://attack.mitre.org/techniques/T1114/"),
        MitreTechnique(id="T1210", name="Exploitation of Remote Services", tactic="Lateral Movement",
                       url="https://attack.mitre.org/techniques/T1210/"),
        MitreTechnique(id="T1046", name="Network Service Discovery", tactic="Discovery",
                       url="https://attack.mitre.org/techniques/T1046/"),
        MitreTechnique(id="T1083", name="File and Directory Discovery", tactic="Discovery",
                       url="https://attack.mitre.org/techniques/T1083/"),
        MitreTechnique(id="T1657", name="Financial Theft", tactic="Impact",
                       url="https://attack.mitre.org/techniques/T1657/"),
        MitreTechnique(id="T1078", name="Valid Accounts", tactic="Defense Evasion",
                       url="https://attack.mitre.org/techniques/T1078/"),
        MitreTechnique(id="T1550", name="Use Alternate Authentication Material", tactic="Lateral Movement",
                       url="https://attack.mitre.org/techniques/T1550/"),
        MitreTechnique(id="T1589", name="Gather Victim Identity Information", tactic="Reconnaissance",
                       url="https://attack.mitre.org/techniques/T1589/"),
        MitreTechnique(id="T1195", name="Supply Chain Compromise", tactic="Initial Access",
                       url="https://attack.mitre.org/techniques/T1195/"),
        MitreTechnique(id="T1199", name="Trusted Relationship", tactic="Initial Access",
                       url="https://attack.mitre.org/techniques/T1199/"),
        MitreTechnique(id="T1552", name="Unsecured Credentials", tactic="Credential Access",
                       url="https://attack.mitre.org/techniques/T1552/"),
        MitreTechnique(id="T1110", name="Brute Force", tactic="Credential Access",
                       url="https://attack.mitre.org/techniques/T1110/"),
    ]
}


def resolve(ids: set[str]) -> list[MitreTechnique]:
    return [TECHNIQUES[i] for i in ids if i in TECHNIQUES]
