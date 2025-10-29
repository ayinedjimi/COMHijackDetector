# 🚀 COM Hijack Detector


**Version:** 3.0
**Partie de:** WinToolsSuite
**Objectif:** Détection de hijacking COM/CLSID et DLL sideloading via analyse registre Windows

---

# 🚀 Voir contenu registre complet

# 🚀 Vérifier processus utilisant ce CLSID

# 🚀 Hash du fichier suspect

# 🚀 HKCU (sans admin)

# 🚀 HKLM (nécessite admin)

## 📋 Description

**COM Hijack Detector** est un outil forensics spécialisé dans la détection des techniques de persistence et d'élévation de privilèges via **COM hijacking**. Cette technique exploite le système Component Object Model (COM) de Windows pour détourner l'exécution de code en remplaçant ou en surchargeant des entrées de registre CLSID légitimes.

### Menaces Détectées

- **HKCU Override** : Surcharge CLSID système via HKEY_CURRENT_USER
- **DLL Sideloading** : DLLs dans répertoires suspects (Temp, AppData)
- **Binaires non signés** : DLLs/EXEs sans signature digitale Microsoft
- **Paths inexistants** : Références vers fichiers supprimés (traces malware)

- --


## ✨ Fonctionnalités Principales

### 1. Scan Registre Complet

#### Ruches Analysées
- **HKCU\Software\Classes\CLSID** : Priorité haute (user-level hijacks)
- **HKLM\SOFTWARE\Classes\CLSID** : CLSIDs système

#### Sous-clés Scannées
- **InprocServer32** : DLLs in-process
- **LocalServer32** : EXE out-of-process

### 2. Détection Heuristique

#### Indicateurs Suspects
1. **HKCU Override HKLM**
   - CLSID existe dans HKLM
   - Surchargé dans HKCU avec DLL différente
   - **Impact** : Hijacking transparent pour applications

2. **Paths Suspects**
   - `\AppData\` : Répertoire utilisateur (malware fréquent)
   - `\Temp\`, `\TMP\` : Fichiers temporaires
   - `\Users\Public\` : Accessible tous utilisateurs
   - `\ProgramData\` : Souvent utilisé par malware
   - `\Downloads\` : Fichiers non installés

3. **Fichiers Non Signés**
   - Vérification via **WinVerifyTrust** API
   - DLLs/EXEs sans certificat Authenticode
   - **Exception** : Logiciels open-source légitimes

4. **Fichiers Inexistants**
   - Références orphelines (malware désinstallé)
   - Traces persistantes dans registre

### 3. Interface Graphique Détaillée

#### ListView 7 Colonnes
- **CLSID** : GUID du composant COM
- **Nom** : Nom descriptif (si disponible)
- **Server** : Chemin DLL/EXE complet
- **Location** : HKCU ou HKLM
- **Signé** : Oui/Non (vérification digitale)
- **Suspect** : OUI/Non (résultat heuristiques)
- **Notes** : Raisons de suspicion détaillées

#### Fonctionnalités
- **Scanner Hijacks** : Lance analyse complète (peut durer plusieurs minutes)
- **Vérifier Signatures** : Info (déjà intégré au scan)
- **Supprimer CLSID** : Instructions PowerShell
- **Exporter CSV** : Sauvegarde UTF-8 avec BOM

### 4. Performance et Threading

- Scan en thread séparé (UI responsive)
- Mise à jour status tous les 100 CLSIDs
- Support interruption (fermeture fenêtre)

- --


## Architecture Technique

### Technologies

- **Langage** : C++ moderne (C++17)
- **APIs Windows** :
  - `advapi32.lib` : RegOpenKeyEx, RegEnumKeyEx (registre)
  - `wintrust.lib` : WinVerifyTrust (signatures)
  - `shlwapi.lib` : PathFileExists

### Algorithme de Scan

```cpp
Pour chaque ruche (HKCU, HKLM):
  Énumérer toutes les sous-clés CLSID
  Pour chaque CLSID:
    Vérifier InprocServer32
    Vérifier LocalServer32
    Si serveur trouvé:
      - Extraire chemin DLL/EXE
      - Vérifier signature digitale
      - Détecter paths suspects
      - Si HKCU: comparer avec HKLM (override?)
      - Ajouter à résultats si suspect
```

### Gestion Mémoire

- Utilisation de `std::vector` pour résultats
- Libération automatique handles registre (RAII pattern implicite)
- Pas de fuites mémoire

- --


## Compilation

### Prérequis

- Windows SDK 10.0+
- Visual Studio 2019/2022 (MSVC)
- C++17 minimum

### Build Automatique

```batch
go.bat
```

### Build Manuelle

```batch
cl.exe /W4 /EHsc /O2 /std:c++17 /D_UNICODE /DUNICODE ^
    /Fe:COMHijackDetector.exe COMHijackDetector.cpp ^
    /link advapi32.lib comctl32.lib wintrust.lib crypt32.lib ^
          shlwapi.lib user32.lib gdi32.lib comdlg32.lib ^
          /SUBSYSTEM:WINDOWS
```

- --


## 🚀 Utilisation

### Lancement

```batch
COMHijackDetector.exe
```

**Note** : Pas besoin de privilèges admin (lecture registre uniquement)

### Workflow Forensics

#### 1. Lancer le Scan
```
Cliquer "Scanner Hijacks"
→ Patience (peut prendre 2-5 minutes)
→ HKCU scanné en premier (priorité)
→ HKLM scanné ensuite (plus volumineux)
```

#### 2. Analyser les Résultats

**Filtrer par priorité** :
1. **Suspect=OUI + Location=HKCU** : Hijacking user-level (très suspect)
2. **Notes contenant "HKCU override HKLM"** : Hijacking confirmé
3. **Signé=Non + Path suspect** : Malware probable

#### 3. Investigation Approfondie

Pour un CLSID suspect :
```powershell
Get-ItemProperty -Path "HKCU:\Software\Classes\CLSID\{GUID}\InprocServer32"

Get-Process | Where-Object {$_.Modules.FileName -like "*suspicious.dll*"}

Get-FileHash -Path "C:\Suspicious\Path\malware.dll" -Algorithm SHA256
```

#### 4. Remédiation

**Suppression CLSID suspect** :
```powershell
Remove-Item -Path "HKCU:\Software\Classes\CLSID\{GUID}" -Recurse -Force

Remove-Item -Path "HKLM:\SOFTWARE\Classes\CLSID\{GUID}" -Recurse -Force
```

**Attention** : Vérifier légitimité avant suppression!

- --


## 💡 Exemples de Détection

### Cas 1 : Hijacking CLSID Système

```
CLSID: {0002DF01-0000-0000-C000-000000000046}
Nom: Internet Explorer
Server: C:\Users\Victim\AppData\Local\Temp\evil.dll
Location: HKCU
Signé: Non
Suspect: OUI
Notes: HKCU override HKLM, AppData directory, Non signé
```

**Verdict** : Malware hijackant CLSID IE pour injecter code au démarrage applications utilisant IE COM.

### Cas 2 : DLL Sideloading

```
CLSID: {A1B2C3D4-E5F6-7890-ABCD-EF1234567890}
Nom: CustomComponent
Server: C:\Users\Public\Downloads\payload.dll
Location: HKCU
Signé: Non
Suspect: OUI
Notes: Public directory, Downloads folder, Non signé, File not found
```

**Verdict** : Trace de malware désinstallé, référence orpheline dans registre.

### Cas 3 : Composant Légitime

```
CLSID: {00021401-0000-0000-C000-000000000046}
Nom: ShellLink
Server: C:\Windows\System32\shell32.dll
Location: HKLM
Signé: Oui
Suspect: Non
Notes: (vide)
```

**Verdict** : Composant Windows légitime.

- --


## Techniques MITRE ATT&CK

### Techniques Détectées

- **T1546.015** : Event Triggered Execution - Component Object Model Hijacking
- **T1574.001** : Hijack Execution Flow - DLL Search Order Hijacking
- **T1112** : Modify Registry

### Tactiques

- **Persistence** : Survie après redémarrage
- **Privilege Escalation** : Si CLSID système hijacké
- **Defense Evasion** : Masquage via CLSIDs légitimes

- --


## Limitations et Considérations

### Limitations Techniques

- **Durée scan** : Plusieurs minutes (milliers de CLSIDs)
- **Faux positifs** : Logiciels open-source non signés légitimes
- **WOW64** : Scan 64-bit uniquement (KEY_WOW64_64KEY)

### Faux Positifs Courants

- **Python packages** : DLLs dans `site-packages` non signées
- **Logiciels développement** : Qt, GTK, etc.
- **Outils admin** : Process Hacker, Sysinternals

### Recommandations

1. **Baseline** : Scanner système propre, sauvegarder CSV
2. **Comparaison** : Diff entre scans (nouveaux CLSIDs?)
3. **Context** : Vérifier nom processus légitime avant suppression
4. **VirusTotal** : Soumettre DLL suspecte pour analyse

- --


## Commandes PowerShell Complémentaires

### Lister CLSIDs HKCU

```powershell
Get-ChildItem -Path "HKCU:\Software\Classes\CLSID" |
    ForEach-Object {
        $server = Get-ItemProperty -Path "$($_.PSPath)\InprocServer32" -ErrorAction SilentlyContinue
        if ($server) {
            [PSCustomObject]@{
                CLSID = $_.PSChildName
                Server = $server.'(default)'
            }
        }
    }
```

### Comparer HKCU vs HKLM

```powershell
$hkcu = Get-Item -Path "HKCU:\Software\Classes\CLSID\{GUID}\InprocServer32"
$hklm = Get-Item -Path "HKLM:\SOFTWARE\Classes\CLSID\{GUID}\InprocServer32"

if ($hkcu.'(default)' -ne $hklm.'(default)') {
    Write-Host "HIJACK DETECTED!" -ForegroundColor Red
}
```

### Exporter tous les CLSIDs

```powershell
reg export "HKCU\Software\Classes\CLSID" hkcu_clsid.reg
reg export "HKLM\SOFTWARE\Classes\CLSID" hklm_clsid.reg
```

- --


## Références Techniques

### Documentation Microsoft

- [Component Object Model (COM)](https://docs.microsoft.com/en-us/windows/win32/com/)
- [CLSID Key](https://docs.microsoft.com/en-us/windows/win32/com/clsid-key-hklm)
- [InprocServer32](https://docs.microsoft.com/en-us/windows/win32/com/inprocserver32)

### Recherche Sécurité

- [COM Hijacking Techniques](https://attack.mitre.org/techniques/T1546/015/)
- [DLL Search Order Hijacking](https://attack.mitre.org/techniques/T1574/001/)

- --


## 🔧 Troubleshooting

### Scan très long (>10 minutes)

**Cause** : Registre HKLM très volumineux (>10000 CLSIDs)

**Solution** : Patience, ou scanner uniquement HKCU (modifier code)

### Faux positifs nombreux

**Cause** : Beaucoup de logiciels non signés installés

**Solution** : Filtrer par "HKCU override HKLM" uniquement

### Erreur "Accès refusé" sur certains CLSIDs

**Cause** : CLSIDs protégés système

**Solution** : Normal, ignoré automatiquement

- --


## 👤 Auteur et Licence

**Développé par** : WinToolsSuite Team
**Version** : 3.0
**Licence** : Usage libre pour analyse forensics et sécurité

- --


## Support

Pour bugs ou questions :
- Vérifier que tous les CLSIDs suspectés ne sont pas de faux positifs
- Utiliser VirusTotal pour validation hashes DLLs suspectes

**Note** : Outil destiné à professionnels sécurité et forensics. Ne pas supprimer CLSIDs sans vérification!


- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

---

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>