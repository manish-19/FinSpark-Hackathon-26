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
    ]
}


def resolve(ids: set[str]) -> list[MitreTechnique]:
    return [TECHNIQUES[i] for i in ids if i in TECHNIQUES]
