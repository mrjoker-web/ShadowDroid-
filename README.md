<div align="center">

```
 _____ _               _             ____             _     _
/ ____| |             | |           |  _ \           (_)   | |
| (___ | |__   __ _  __| | _____      | |_) |_ __ ___  _  __| |
\___ \| '_ \ / _` |/ _` |/ _ \ \ /\ / /  _ <| '__/ _ \| |/ _` |
____) | | | | (_| | (_| | (_) \ V  V /| |_) | | | (_) | | (_| |
|_____/|_| |_|\__,_|\__,_|\___/ \_/\_/ |____/|_|  \___/|_|\__,_|
```

### `// Android ADB Pentest & MDM Audit Tool — Shadow Suite`

**Recon · App Analysis · Data Dump · Network · MDM Audit**

[![Python](https://img.shields.io/badge/Python-3.6+-3776AB?style=for-the-badge&logo=python&logoColor=white)](.)
[![ADB](https://img.shields.io/badge/ADB-Required-3DDC84?style=for-the-badge&logo=android&logoColor=white)](.)
[![No Dependencies](https://img.shields.io/badge/dependencies-none-52c98b?style=for-the-badge)](.)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey?style=for-the-badge)](.)
[![License](https://img.shields.io/badge/license-MIT-f0c94d?style=for-the-badge)](.)
[![Shadow Suite](https://img.shields.io/badge/Shadow-Suite-e05260?style=for-the-badge)](https://github.com/mrjoker-web)

</div>

---

## `> about`

**ShadowDroid** é uma ferramenta de pentest Android via ADB Shell, construída em Python puro, desenhada para **auditorias profissionais de dispositivos MDM/enterprise**.

Sem dependências externas. Liga, corre, audita.

```
ShadowSub      →  encontra subdomínios
     ↓
ShadowProbe    →  verifica hosts ativos
     ↓
ShadowScan     →  analisa portas e serviços
     ↓
ShadowScanner  →  network scanner profundo
     ↓
ShadowDroid    →  pentest Android via ADB   ← és aqui
```

---

## `> modules`

```
┌─────────────────────────────────────────────────────────────────┐
│                          MÓDULOS                                │
├────────────────────┬────────────────────────────────────────────┤
│ 🔍 Device Recon     │ Info do dispositivo, root, SELinux,        │
│                    │ encriptação, ADB TCP, developer options     │
├────────────────────┼────────────────────────────────────────────┤
│ 📦 App Analysis     │ Apps de terceiros, permissões perigosas,   │
│                    │ actividades exportadas, flags DEBUGGABLE    │
├────────────────────┼────────────────────────────────────────────┤
│ 💾 Data Dump        │ SMS, contactos, call log, ficheiros        │
│                    │ sensíveis (.db, .key, .pem, .json…)        │
├────────────────────┼────────────────────────────────────────────┤
│ 🌐 Network Analysis │ Interfaces, conexões ativas, proxy HTTP,   │
│                    │ DNS, VPN, portas suspeitas                  │
├────────────────────┼────────────────────────────────────────────┤
│ 🛡️  MDM Audit        │ Device admin apps, políticas de password,  │
│                    │ certificados CA de utilizador, Knox, Work   │
│                    │ Profile                                     │
├────────────────────┼────────────────────────────────────────────┤
│ 📄 JSON Report      │ Export estruturado para relatórios         │
│                    │ de auditoria profissional                   │
└────────────────────┴────────────────────────────────────────────┘
```

---

## `> what it detects`

**🔴 Crítico**
```
✗ Dispositivo rooted (su binary presente)
✗ Disco não encriptado
✗ ADB over TCP activo (porta exposta remotamente)
✗ Certificados CA instalados pelo utilizador (risco MITM)
✗ Apps com flag DEBUGGABLE activa
```

**🟠 Alto**
```
✗ Unknown sources habilitado
✗ Permissões perigosas granted (SMS, câmara, localização, microfone…)
✗ Actividades Android exportadas (superfície de ataque)
✗ Proxy HTTP configurado (risco MITM)
✗ Portas suspeitas abertas (4444, 5555, 1337, 9001…)
```

**🟡 Médio / Info**
```
! Developer options activas
! Backup de apps permitido (dados extraíveis via ADB)
! VPN detectada
! Work profile presente
! Samsung Knox warranty bit alterado
```

---

## `> requirements`

```bash
Python 3.6+
ADB (Android Debug Bridge) — Android Platform Tools
```

**Instalar ADB:**

```bash
# Ubuntu / Debian
sudo apt install adb

# macOS
brew install android-platform-tools

# Windows
# Download: https://developer.android.com/tools/releases/platform-tools
```

**No dispositivo Android:**
> Definições → Sobre o telefone → toca 7x em "Número de compilação"
> → Definições → Opções de programador → Depuração USB → Activar

---

## `> install`

```bash
git clone https://github.com/mrjoker-web/ShadowDroid.git
cd ShadowDroid

chmod +x shadowdroid.py

python shadowdroid.py --help
```

---

## `> usage`

```bash
python shadowdroid.py [módulos] [opções]
```

### Exemplos

```bash
# Ver dispositivos conectados
python shadowdroid.py --list-devices

# Audit completo (todos os módulos)
python shadowdroid.py --all

# Audit completo + exportar relatório JSON
python shadowdroid.py --all -o report.json

# Device específico (quando há múltiplos conectados)
python shadowdroid.py -s emulator-5554 --all

# Só recon do dispositivo
python shadowdroid.py --recon

# Só análise de apps (todas as apps, modo completo)
python shadowdroid.py --apps --full-apps

# Dump de dados para pasta específica
python shadowdroid.py --dump --dump-dir ./auditoria_cliente

# Análise de rede
python shadowdroid.py --network

# Audit MDM / enterprise
python shadowdroid.py --mdm

# Combinar módulos à escolha
python shadowdroid.py --recon --mdm --network -o report.json

# Output sem cores (para logs / pipes)
python shadowdroid.py --all --no-color
```

### Todas as opções

```
-s, --serial        Serial do dispositivo alvo (ver: adb devices)
--all               Executar todos os módulos
--recon             Recon do dispositivo e estado de segurança
--apps              Análise de apps e permissões
--dump              Dump de dados (SMS, contactos, ficheiros)
--network           Análise de rede
--mdm               Audit MDM / enterprise
--full-apps         Analisar TODAS as apps (mais lento)
--dump-dir DIR      Directório de output para dump (default: ./shadowdroid_dump)
-o, --output FILE   Exportar relatório JSON
--no-color          Output sem cores ANSI
--list-devices      Listar dispositivos ADB conectados
-h, --help          Mostrar ajuda
```

---

## `> output example`

```
  ── DEVICE RECON ───────────────────────────────────────────────

  [*] Fetching device properties...
      Brand                          Samsung
      Model                          Galaxy S21
      Android version                13
      API level                      33
      Security patch                 2024-01-01
      Encryption                     encrypted

  ── ROOT & SECURITY STATE ──────────────────────────────────────

  [!!] Root (su binary): DETECTED
  [+]  SELinux: Enforcing
  [!!] ADB over TCP enabled on port 5555 — EXPOSURE RISK
  [!]  Unknown sources: ENABLED
  [+]  Disk encryption: encrypted

  ── APP ANALYSIS ───────────────────────────────────────────────

  [*] Found 47 third-party apps
  [*] Deep-analysing 20 apps...

  com.example.suspicious
  [!!] DEBUGGABLE flag set
  [!]  Backup allowed (data extractable via ADB)
  [!]  3 exported activity(ies)
      Perms: READ_SMS, RECORD_AUDIO, ACCESS_FINE_LOCATION

  ── MDM AUDIT ──────────────────────────────────────────────────

  [!!] 2 user CA certificate(s) installed — MITM risk
       • abc12345.0
       • def67890.0

  ── AUDIT SUMMARY ──────────────────────────────────────────────

  Total findings: 6

  [!!] Device is ROOTED
  [!!] ADB over TCP on port 5555
  [!!] 2 user CA cert(s) installed — MITM risk
  [!]  Unknown sources enabled
  [!]  com.example.suspicious: DEBUGGABLE flag set
  [!]  com.example.suspicious: Backup allowed
```

---

## `> json report`

```json
{
  "meta": {
    "tool": "ShadowDroid v1.0",
    "author": "Mr Joker — github.com/mrjoker-web",
    "suite": "Shadow Suite",
    "generated": "2025-01-15T22:31:04"
  },
  "results": {
    "recon": {
      "Brand": "Samsung",
      "Android version": "13",
      "rooted": true,
      "selinux": "Enforcing",
      "encryption": "encrypted",
      "adb_tcp_port": "5555"
    },
    "apps": {
      "findings": [
        {
          "package": "com.example.app",
          "issue": "DEBUGGABLE flag set",
          "level": "crit"
        }
      ]
    },
    "mdm": {
      "user_certs": ["abc12345.0", "def67890.0"]
    },
    "network": {
      "suspicious_ports": [
        { "port": 5555, "desc": "ADB over TCP" }
      ]
    }
  }
}
```

---

## `> roadmap`

```
✅ Device recon & security state
✅ App analysis — permissões, flags, actividades exportadas
✅ Data dump — SMS, contactos, call log, ficheiros sensíveis
✅ Network analysis — interfaces, portas, proxy, VPN, DNS
✅ MDM audit — certs, políticas, Knox, Work Profile
✅ JSON report export
🔄 SSL pinning detection
🔄 Frida integration — runtime app analysis
🔄 CVE lookup por versão Android detectada
🔄 Report HTML automático para clientes
🔄 ADB over WiFi auto-connect
🔄 Integração com Shadow CLI — pipeline unificado
```

---

## `> shadow suite`

| Tool | Descrição | Repo |
|------|-----------|------|
| 🌐 ShadowSub | Subdomain finder | [mrjoker-web/ShadowSub](https://github.com/mrjoker-web/ShadowSub) |
| ⚡ ShadowProbe | HTTP/HTTPS probe | [mrjoker-web/ShadowProbe](https://github.com/mrjoker-web/ShadowProbe) |
| 🔍 ShadowScan | Recon tool | [mrjoker-web/ShadowScan-Tool](https://github.com/mrjoker-web/ShadowScan-Tool) |
| 🛡️ ShadowScanner | Network scanner | [mrjoker-web/ShadowScanner](https://github.com/mrjoker-web/ShadowScanner) |
| 📱 ShadowDroid | Android ADB audit | **este repo** |

---

## `> disclaimer`

```
⚠  AVISO LEGAL

Esta ferramenta foi desenvolvida exclusivamente para:
  • Auditorias profissionais em dispositivos autorizados
  • Testes em dispositivos próprios ou de laboratório
  • Fins educacionais e de investigação em segurança

A utilização em dispositivos sem autorização expressa é ilegal.
O autor não se responsabiliza por qualquer uso indevido.
Utiliza sempre de forma ética e dentro da lei.
```

---

## `> author`

<div align="center">

Feito por **[Mr Joker](https://github.com/mrjoker-web)** — Aspiring Pentester & Python Tools Developer · Lisboa, PT

[![GitHub](https://img.shields.io/badge/GitHub-mrjoker--web-181717?style=for-the-badge&logo=github)](https://github.com/mrjoker-web)
[![Telegram](https://img.shields.io/badge/Telegram-mr__joker78-2CA5E0?style=for-the-badge&logo=telegram&logoColor=white)](https://t.me/mr_joker78)
[![Twitter/X](https://img.shields.io/badge/X-mrjoker3790-000000?style=for-the-badge&logo=x&logoColor=white)](https://x.com/mrjoker3790)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Mr%20Joker-0e76a8?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/mr-joker-951ab2357)

*Se achares útil, deixa uma ⭐ — ajuda o projeto a crescer!*

</div>
