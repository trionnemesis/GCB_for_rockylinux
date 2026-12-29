# Rocky Linux 9 政府組態基準 (GCB) 自動化檢測與套用腳本

[![License](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![OS](https://img.shields.io/badge/OS-Rocky%20Linux%209-red.svg)](https://rockylinux.org/)
[![Shell](https://img.shields.io/badge/Shell-Bash-green.svg)](https://www.gnu.org/software/bash/)

一鍵檢測與套用 Rocky Linux 9 / RHEL 9 的臺灣政府組態基準 (GCB)，讓系統資安硬化不必再靠人工逐條核對。

This project provides Bash scripts that automate compliance checking and hardening for Taiwan's Government Configuration Baseline (TWGCB-01-012) on Rocky Linux 9 / RHEL 9, covering OS-level and Apache HTTP Server settings. It replaces manual, checklist-driven audits with repeatable, read-only checks and scripted remediation, backed by detailed logs for every run.

這是一套協助系統工程師將 Rocky Linux 9 系統設定符合臺灣政府組態基準 (GCB) 資安要求的自動化工具集，提供完整的檢測與設定功能。

## 📋 目錄

- [專案簡介](#專案簡介)
- [重要警告與免責聲明](#重要警告與免責聲明)
- [系統需求](#系統需求)
- [專案結構](#專案結構)
- [功能說明](#功能說明)
- [使用方法](#使用方法)
- [日誌與記錄](#日誌與記錄)
- [故障排除](#故障排除)
- [注意事項](#注意事項)

## 🎯 專案簡介

**目的**：簡化並加速 Rocky Linux 9 系統的 GCB 安全性設定與檢測流程，透過自動化腳本減少人為疏失，確保設定一致性。

**依據文件**：
- `TWGCB-01-012` Red Hat Enterprise Linux 9 政府組態基準說明文件(伺服器) v1.2
- `TWGCB-04-007` Apache HTTP Server 2.4 政府組態基準說明文件 v1.2

**核心特色**：
- 🔍 **完整檢測**：全面掃描系統現狀與 GCB 規範的符合程度
- ⚙️ **自動化設定**：一鍵套用 GCB 安全性組態
- 📊 **詳細報告**：提供彩色終端輸出和完整日誌記錄
- 🛡️ **安全設計**：檢測腳本為唯讀操作，設定腳本包含安全檢查
- 🔄 **可重複執行**：腳本設計支援多次執行而不造成衝突

## ⚠️ 重要警告與免責聲明

### 🚨 高風險操作警告

- **設定腳本** (`GCB_SET/`) 會對系統進行大量且深層的組態變更
- 包括修改核心參數、服務設定、使用者權限及防火牆規則
- **絕對禁止**在未經測試的情況下於正式生產環境執行

### 📋 執行前必要準備

1. **完整系統備份**：執行任何設定腳本前必須備份整個系統
2. **測試環境驗證**：先在隔離的測試機器上進行完整測試
3. **專業知識要求**：執行者應具備 Linux 系統管理及維運經驗
4. **理解腳本內容**：充分理解腳本中各項指令及其影響

### 📜 免責聲明

- **檢測腳本** (`GCB_CHECK/`) 為唯讀操作，相對安全
- 對於使用此腳本可能造成的任何系統損壞或資料遺失，開發者概不負責
- 使用者須自行承擔所有風險

## 💻 系統需求

### 作業系統
- Rocky Linux 9.x (推薦最新版本)
- Red Hat Enterprise Linux 9.x (相容)

### 執行權限
- **必須**以 `root` 權限執行所有腳本
- 建議使用 `sudo` 而非直接 root 登入

### 系統資源
- 磁碟空間：至少 500MB 可用空間 (用於日誌和備份)
- 記憶體：建議 2GB 以上
- 網路：部分功能需要網際網路連線

## 📁 專案結構

```
Rocky-Linux-9-GCB/
├── README.md                          # 專案說明文件
├── GCB_CHECK/                         # 檢測腳本目錄 (唯讀操作)
│   ├── GCB_check.sh                   # 主要 OS GCB 合規性檢測 (850行)
│   └── GCB_check_apache.sh            # Apache 2.4 GCB 合規性檢測 (592行)
└── GCB_SET/                           # 設定腳本目錄 (會修改系統)
    ├── GCB.sh                         # 主要 OS GCB 組態套用 (971行)
    ├── GCB_apache.sh                  # Apache 2.4 強化設定 (381行)
    ├── GCB_sshd.sh                    # SSH 伺服器強化 (227行)
    └── iptables_to_firewalld.sh       # 防火牆規則轉換工具 (212行)
```

## 🔧 功能說明

### 📊 檢測腳本 (GCB_CHECK/)

#### `GCB_check.sh` - 作業系統 GCB 合規性檢測
- **功能**：依據 `TWGCB-01-012` 對 RHEL 9 系統進行全面合規性掃描
- **檢測範圍**：
  - 磁碟與檔案系統安全性
  - 系統設定與維護
  - 系統服務管理
  - 網路安全設定
  - SELinux 配置
  - 帳號與存取控制
  - cron 與 at 排程限制
  - SSH 伺服器設定
- **輸出格式**：
  - 終端機彩色顯示：🟢 PASS、🔴 FAIL、🟡 SKIP
  - 詳細日誌：`/var/log/rhel9_gcb_check_YYYYMMDD_HHMMSS.log`
  - 統計摘要：通過/未通過數量與完成比率

#### `GCB_check_apache.sh` - Apache 伺服器 GCB 合規性檢測
- **功能**：依據 `TWGCB-04-007` 檢測 Apache HTTP Server 2.4 組態
- **檢測項目**：66 個 GCB 檢查點
- **檢測範圍**：
  - 模組啟用狀態
  - 執行身份與權限
  - 存取控制設定
  - SSL/TLS 安全配置
  - 資訊洩露防護
  - DoS 攻擊防護
- **預設路徑**：`/usr/local/apache`
- **輸出格式**：即時 CLI 結果 + 詳細 Log 檔案

### ⚙️ 設定腳本 (GCB_SET/)

#### `GCB.sh` - 主要作業系統 GCB 組態套用
- **功能**：系統強化的核心腳本，涵蓋 GCB 標準中絕大部分的安全性設定
- **主要模組**：
  - 磁碟與檔案系統強化
  - 系統設定與維護參數
  - 系統服務安全配置
  - 網路安全設定
  - 日誌與稽核配置
  - 帳號與存取控制
  - 防火牆規則設定
- **安全特性**：
  - 高風險操作顯示明確警告
  - 磁碟分割等操作需要手動確認
  - 完整錯誤記錄和復原資訊
- **日誌位置**：`/var/log/gcb/`

#### `GCB_sshd.sh` - SSH 伺服器強化
- **功能**：專門強化 OpenSSH 伺服器 (sshd) 安全性
- **自動備份**：執行前自動備份 `sshd_config` 與 `/etc/pam.d` 目錄
- **核心設定**：
  - 強制使用 SSH Protocol 2
  - 禁止 root 直接登入
  - 限制認證嘗試次數
  - 設定閒置超時時間
  - 強化加密演算法
  - PAM 安全模組配置
- **錯誤處理**：sshd 重啟失敗時自動匯出錯誤日誌
- **網路檢查**：自動檢測外部網路連線狀態

#### `GCB_apache.sh` - Apache 網站伺服器強化
- **功能**：強化 Apache 2.4 網站伺服器以符合 GCB 規範
- **自動備份**：執行前自動備份 `httpd.conf`
- **主要設定**：
  - 停用非必要模組
  - 設定安全執行身份 (apache:apache)
  - 強化 SSL/TLS 配置 (僅啟用 TLSv1.2+)
  - 防止資訊洩露
  - 緩解 DoS 攻擊
  - 模組化 SSL 設定至 `/usr/local/apache/conf/SSLData/`
- **預設路徑**：`/usr/local/apache/`

#### `iptables_to_firewalld.sh` - 防火牆規則轉換工具
- **功能**：將舊有 iptables 規則遷移至 RHEL 9 預設的 firewalld
- **智慧轉換**：
  - 自動轉換簡單的 INPUT 規則
  - 識別無法轉換的複雜規則 (NAT、FORWARD)
  - 生成對應的 firewalld 指令
- **安全確認**：
  - 列出將執行的指令
  - 顯示無法轉換的規則
  - 要求使用者輸入 `yes` 確認
- **目標區域**：預設加入到 `public` zone

## 🚀 使用方法

### 建議流程：檢測 → 設定 → 再檢測

#### 1. Clone 專案並設定執行權限
```bash
# Clone 專案
git clone https://github.com/trionnemesis/GCB_for_rockylinux.git
cd GCB_for_rockylinux

# 設定執行權限
chmod +x GCB_CHECK/*.sh
chmod +x GCB_SET/*.sh
```

#### 2. 首次系統檢測
```bash
# 檢測作業系統 GCB 合規性
sudo ./GCB_CHECK/GCB_check.sh

# 檢測 Apache 伺服器 (如果已安裝)
sudo ./GCB_CHECK/GCB_check_apache.sh
```

#### 3. 系統強化設定

⚠️ **在執行設定腳本前，請務必備份系統！**

```bash
# 主要作業系統強化
sudo ./GCB_SET/GCB.sh

# SSH 伺服器強化
sudo ./GCB_SET/GCB_sshd.sh

# Apache 伺服器強化 (如果需要)
sudo ./GCB_SET/GCB_apache.sh
```

#### 4. 防火牆遷移 (選用)
```bash
# 如果需要從 iptables 遷移到 firewalld
sudo ./GCB_SET/iptables_to_firewalld.sh /path/to/iptables/rules
```

#### 5. 設定後驗證
```bash
# 重新檢測確認設定效果
sudo ./GCB_CHECK/GCB_check.sh
sudo ./GCB_CHECK/GCB_check_apache.sh
```

### 進階使用選項

#### 檢視特定日誌
```bash
# 查看最新的檢測日誌
ls -la /var/log/*gcb_check*

# 查看設定日誌
ls -la /var/log/gcb/
```

#### 自訂 Apache 路徑
如果 Apache 安裝在非標準路徑，請編輯腳本中的路徑變數：
```bash
# 編輯 GCB_check_apache.sh 和 GCB_apache.sh
APACHE_ROOT="/your/custom/apache/path"
```

## 📝 日誌與記錄

### 日誌檔案位置

| 腳本類型 | 日誌位置 | 檔案命名格式 |
|---------|---------|-------------|
| OS 檢測 | `/var/log/` | `rhel9_gcb_check_YYYYMMDD_HHMMSS.log` |
| Apache 檢測 | `/var/log/` | `apache_gcb_check_YYYYMMDD_HHMMSS.log` |
| OS 設定 | `/var/log/gcb/` | `gcb_YYYY-MM-DD_HHMMSS.log` |
| 錯誤記錄 | `/var/log/gcb/` | `gcb_errors_YYYY-MM-DD_HHMMSS.log` |

### 備份檔案位置

| 腳本 | 備份位置 | 內容 |
|-----|---------|------|
| `GCB_sshd.sh` | `/root/gcb_backup_YYYYMMDD_HHMMSS/` | `sshd_config`, `/etc/pam.d/` |
| `GCB_apache.sh` | 設定檔目錄 | `httpd.conf.backup` |

### 日誌內容說明

- **檢測日誌**：包含每個檢查項目的詳細結果、統計摘要
- **設定日誌**：記錄所有執行的指令和其輸出
- **錯誤日誌**：記錄執行失敗的指令和行號

## 🔧 故障排除

### 常見問題

#### 1. 權限不足錯誤
```bash
錯誤：無法在 /var/log/ 中建立日誌檔案
```
**解決方案**：確保使用 `sudo` 或 root 權限執行

#### 2. SSH 服務重啟失敗
**解決方案**：
- 檢查 `/var/log/gcb/` 中的錯誤日誌
- 使用備份的 `sshd_config` 復原設定
- 執行 `sudo systemctl status sshd` 查看詳細錯誤

#### 3. Apache 服務異常
**解決方案**：
- 使用備份的 `httpd.conf` 復原
- 執行 `sudo /usr/local/apache/bin/apachectl configtest` 檢查設定語法
- 檢查 SSL 憑證檔案路徑是否正確

#### 4. 防火牆規則轉換失敗
**解決方案**：
- 檢查原始 iptables 規則格式
- 手動處理無法自動轉換的規則
- 使用 `firewall-cmd --list-all` 驗證結果

### 復原程序

#### 快速復原 SSH 設定
```bash
# 復原 SSH 設定 (使用備份)
sudo cp /root/gcb_backup_*/sshd_config /etc/ssh/
sudo systemctl restart sshd
```

#### 復原 Apache 設定
```bash
# 復原 Apache 設定
sudo cp /usr/local/apache/conf/httpd.conf.backup /usr/local/apache/conf/httpd.conf
sudo /usr/local/apache/bin/apachectl restart
```

## 📋 注意事項

### 手動操作項目

執行設定腳本時，請留意顯示 `[!]` 標記的手動操作需求：

1. **磁碟分割設定**：需要手動配置符合 GCB 要求的分割表
2. **GRUB 密碼設定**：需要手動設定開機密碼
3. **憑證管理**：SSL/TLS 憑證需要手動申請和配置
4. **使用者帳號**：特殊使用者帳號權限需要人工審核

### 系統相容性

- **CentOS Stream 9**：部分相容，建議測試後使用
- **AlmaLinux 9**：高度相容
- **Oracle Linux 9**：部分相容

### 效能影響

- 設定後系統可能出現輕微效能影響 (安全性優先)
- 建議在非尖峰時間執行設定作業
- 大型生產環境建議分批執行

### 定期維護

- 建議每季度重新執行檢測腳本
- 定期更新腳本以符合最新 GCB 標準
- 保持系統和安全修補程式的更新

---

**維護者**：warden
**最後更新**：2026-12-29
**版本**：2.3

### 變更紀錄

- **v2.3 (2026-12-29)**：修正 `GCB_check.sh` 檔案系統模組停用檢查的判斷式邏輯反轉問題（issue #37），並完成排程複核。
  - **問題**：`check_filesystem` 中 `TWGCB-01-012-0001/0002/0003/0031` 與 `0285~0300` 迴圈共 5 處，皆誤寫為 `if ! modprobe -n -v <module> | grep -q "install /bin/true" && ...`。多了一個 `!`，導致邏輯恰好反轉：當 `GCB_SET/GCB.sh` 已正確於 `/etc/modprobe.d/` 寫入 `install <module> /bin/true` 停用模組後，`modprobe -n -v` 會印出該行、`grep -q` 成功（回傳 0），但前面多餘的 `!` 把它取反為假，導致整個 `&&` 條件短路為假而誤判 `print_fail`；反之若模組**未**停用，`grep` 找不到字串、`!` 取反為真，条件反而可能誤判為 `print_pass`（視 `lsmod` 結果而定）。此與 issue #37 回報「執行 `GCB.sh` 後，`GCB_check.sh` 中所有檔案系統相關設定全部變成 FAIL」之現象與其附上的程式碼片段完全吻合。
  - **修正**：移除誤加的 `!`，改為 `if modprobe -n -v <module> 2>/dev/null | grep -q "install /bin/true" && ! lsmod | grep -q <module>; then`（即「已設定停用」且「目前未載入」才判定 PASS），並統一加上 `2>/dev/null` 抑制既有模組不存在時的錯誤輸出。影響範圍：`TWGCB-01-012-0001`（cramfs）、`0002`（squashfs）、`0003`（udf）、`0031`（usb-storage），以及 `0285~0300` 迴圈所涵蓋之 `freevxfs`、`hfs`、`hfsplus`、`jffs2`、`afs`、`ceph`、`cifs`、`exfat`、`ext`、`fat`、`fscache`、`fuse`、`gfs2`、`nfs_common`、`nfsd`、`smbfs_common`，共 19 項規則判定邏輯。未變更任何規則之期望值（仍要求模組停用），僅修正判斷式本身的邏輯錯誤。
  - **基準版本複核**：依排程任務要求，以 [NICS 國家資通安全研究院](https://www.nics.nat.gov.tw/) 網站公布之最新資訊為準核對。本工作階段直接連線 `www.nics.nat.gov.tw`、`nics.nat.gov.tw`、`download.nics.nat.gov.tw` 皆 DNS 解析失敗（環境網路政策封鎖，與歷次複核結論一致，非暫時性問題），改以公開 web search 交叉比對官方文件檔名、版本與發布資訊。本次搜尋未取得 `TWGCB-01-012`（RHEL 9）或 `TWGCB-04-007`（Apache 2.4）之新版公告，現行版本仍為 `v1.2`／`v1.2`，與本專案已實作版本一致，故**不**調整任何規則期望值。
  - **分支合併狀態**：本分支基於最新 `main`（`272d01c0`）建立，含實質程式碼修正，與既有三個純文件複核分支 **PR #35**、**PR #36**、**PR #38**（三者對目前 `main` 均可各自乾淨合併，但三者皆修改 README 同一段落，彼此合併會衝突）不同範疇；建議維護者優先合併本 PR（含真實缺陷修正），再將 #35、#36、#38 之複核結論視為已被本次異動涵蓋而關閉，避免重複分支持續累積。
- **2026-09-20（官方版本複核，僅文件修正）**：透過瀏覽器實際載入 [NICS GCB 說明文件清單](https://www.nics.nat.gov.tw/core_business/cybersecurity_defense/GCB/GCB_Documentation/)，核對官方列示版本與文件下載項目。
  - `TWGCB-01-012`（Red Hat Enterprise Linux 9，伺服器）列為 **v1.2_1140612**；`TWGCB-04-007`（Apache HTTP Server 2.4）列為 **v1.2_1111226**，均與專案標示的基準版本一致。官方清單提供 PDF、DOCX 下載連結與 SHA256。
  - 移除本次草稿中與本專案無關的 macOS／Fortinet 敘述；官方清單已列出 Fortinet Fortigate 7 v1.0_1150626，先前紀錄中的「仍為預告項目」不作為現況依據。
  - 本次核對限於官方文件版本，不代表重新完成全部規則或執行期符合性驗證。
  - 僅更新 README 複核紀錄與日期，未修改 `GCB_CHECK/*.sh`、`GCB_SET/*.sh`、規則期望值或專案版本。
- **2026-09-12（複核，無規則異動）**：依排程任務再次核對 NICS（國家資通安全研究院）現行公告之 GCB 版本。
  - 本工作階段的網路政策同樣封鎖直接連線 `www.nics.nat.gov.tw` / `download.nics.nat.gov.tw`（egress 被擋），改以公開網路搜尋交叉比對官方文件檔名與發布資訊。
  - 確認 **`TWGCB-01-012`（Red Hat Enterprise Linux 9 政府組態基準說明文件，伺服器）現行仍為 v1.2（中華民國114年6月12日 / 1140612）**，與 **`TWGCB-04-007`（Apache HTTP Server 2.4）v1.2** 一致，與 2026-07-17（v2.2）、2026-08-19、2026-09-10 三次複核結論相同，未發現官方已發布新版本。
  - 進一步查證 NICS 網站「115年政府組態基準GCB說明文件（預告版）」頁面（`/core_business/cybersecurity_defense/GCB/gcbreview/`）之公開報導內容，115年度新增項目為 **Apple macOS 15.x（TWGCB-01-015，預告版，約68項）** 與 **Fortinet FortiGate（TWGCB-03-006，預告版）**，均未見 Red Hat Enterprise Linux 9 或 Apache HTTP Server 2.4 相關項目被列入本次預告更新範圍，故本次**不**調整任何規則期望值或版本標示。
  - 因此本次**未修改** `GCB_CHECK/*.sh` 或 `GCB_SET/*.sh` 之任何檢測邏輯或期望值，僅更新本文件之複核紀錄與最後更新日期。
- **v2.2 (2026-07-17)**：補齊 `GCB_check.sh` 與 `GCB_SET/GCB.sh`（及 `GCB_SET/GCB_sshd.sh`）之間的規則覆蓋落差，並修正 v2.1 變更紀錄中「已完成」但實際程式碼尚未落地之項目
  - **基準版本複核**：確認 NICS（國家資通安全研究院）現行公告仍為 `TWGCB-01-012 v1.2`（中華民國114年6月12日 / 1140612）與 `TWGCB-04-007 v1.2`，未發現官方已發布新版本。本工作階段的網路政策阻擋直接連線 `www.nics.nat.gov.tw` / `download.nics.nat.gov.tw`（回應403），已改以公開網路搜尋交叉比對官方檔名與發布資訊確認版本未變。
  - **修正說明落差**：v2.1 變更紀錄曾記載「0255 SSH Protocol 檢查修正」「0235 TMOUT 與 0238 umask 檢查擴大涵蓋」「0221/0310/0311 檢查新增」「`check_cron` 函式新增」等項目，但實際程式碼於 v2.1 當時並未真正落地。本次一併補齊程式碼，使其與紀錄相符，並修正 ID 對應錯誤：
    - 修正 ID 對應：原 `0235`（TMOUT）→ 正確應為 `0236`；原 `0238`（umask）→ 正確應為 `0239/0240`（與 `GCB_SET/GCB.sh` 中對應規則標籤一致）
    - 新增 `0235` 系統帳號（UID < UID_MIN）shell 應為 nologin/false 檢查
    - 新增 `0238` root 帳號主要群組 GID = 0 檢查
    - 新增 `0221` 通行碼 SHA512 雜湊檢查（同時檢查 `/etc/login.defs` 與 PAM）
    - 新增 `0308` rsyslog logrotate 設定檢查
    - 新增 `0309` root 帳號（`.bashrc`/`.bash_profile`）umask 檢查
    - 新增帳戶鎖定相關 `0310` faillock even_deny_root/root_unlock_time、`0311` pwquality maxsequence 檢查
    - 新增 `0312` authselect without-nullok（或 PAM 不含 nullok）檢查
    - 新增 `0315` SSH GSSAPIAuthentication=no 檢查（對應 `GCB_SET/GCB_sshd.sh` 之設定）
    - 新增 `check_cron` 函式，補齊 `0189`（crond 服務）、`0190/91`（`/etc/crontab` 權限）、`0192/93`~`0200/01`（`cron.{hourly,daily,weekly,monthly,d}` 目錄權限）、`0202`（cron.allow）、`0203`（at.allow）、`0204`（cron 日誌記錄）
    - 修正 `0255` SSH `Protocol` 檢查：OpenSSH 7.4+ 已移除該指令，未顯式設定即視為合規；僅當顯式設定為 `Protocol 1` 時才判定不合規
    - `0236` TMOUT 與 `0239/40` umask 檢查涵蓋範圍擴大至 `/etc/profile.d/*.sh` 與 `/etc/login.defs`
  - 此問題與程式碼修正方向已於 issue #4 及既有草稿 PR #16–#22、#24、#27（與 #24 內容重複）中多次提出；本次於最新 `main` 之上重新驗證每一項規則的邏輯（逐一比對 `GCB_SET/GCB.sh` 實際套用的設定值），並直接落地至 `GCB_CHECK/GCB_check.sh`。
- **v2.1 (2026-06-11)**：對齊 NICS 發布之 `TWGCB-01-012 v1.2`（中華民國 114 年 6 月 12 日）
  - `GCB_check.sh`：
    - 修正 `TWGCB-01-012-0285~0300` 檔案系統檢查使用實際規則編號（原為 `XXXX` 佔位符）
    - 補齊 `nfs_common (0298)`、`smbfs_common (0300)` 兩項
    - 新增 `0033` sudo 套件、`0034` use_pty、`0035` logfile 檢查
- **v2.0**：新增日誌匯出至 `/var/log/`、檔案數量統計、CLI 統計摘要

如有問題或建議，請透過 GitHub Issues 回報。

## 🔗 Related projects

- [GCB_for_window11](https://github.com/trionnemesis/GCB_for_window11) — 同系列的 Windows 11 GCB 自動化檢測與套用腳本
