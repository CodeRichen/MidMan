# MidMan - 網路流量監聽工具

一個強大的網路中間人攻擊(MITM)和流量監聽工具,用於教育和網路安全研究。

## 🎯 功能特色

### 核心功能
- **ARP 欺騙攻擊** - 雙向 ARP 欺騙,完全控制流量
- **流量監聽** - 捕獲和分析網路封包
- **SNI 提取** - 從 HTTPS 握手中提取域名
- **服務識別** - 自動識別 YouTube, Facebook, Google 等服務
- **反向 DNS** - 自動查詢 IP 對應的域名
- **DNS 監聽** - 捕獲 DNS 查詢請求
- **HTTP 解析** - 完整的 URL 和內容分析

### 安全特性
- ✅ 只針對指定 IP,不影響其他裝置
- ✅ 暫時性修改,不會造成永久破壞
- ✅ 自動恢復機制
- ✅ 緊急恢復腳本

## 📦 工具列表

### 主要程式
- `nidman` - ARP 欺騙工具
- `traffic_monitor` - 基礎流量監聽器
- `traffic_monitor_enhanced` - 增強版監聽器 (推薦!)

### 啟動腳本
- `full_monitor.sh` - 基礎版一鍵啟動
- `full_monitor_enhanced.sh` - 增強版一鍵啟動 ⭐
- `start_monitor.sh` - 只啟動 ARP 欺騙
- `monitor_traffic.sh` - 只啟動流量監聽

### 輔助工具
- `check_setup.sh` - 環境檢查
- `emergency_restore.sh` - 緊急恢復
- `scan_network.sh` - 網路掃描

## 🚀 快速開始

### 安裝依賴
```bash
# Ubuntu/Debian
sudo apt-get update
sudo apt-get install build-essential

# 編譯程式
make
```

### 使用方式

#### 方法 1: 增強版 (推薦)
```bash
sudo ./full_monitor_enhanced.sh
```

#### 方法 2: 基礎版
```bash
sudo ./full_monitor.sh
```

### 在手機上測試
1. 開關飛航模式 (清除 DNS 快取)
2. 打開 YouTube
3. 觀察終端顯示流量

## 📊 輸出範例

```
[2025-11-18 22:36:24] 🌐 HTTPS 訪問 (SNI)
  網站: www.youtube.com
  目的 IP: 142.250.204.46
  來源: 192.168.0.156
----------------------------------------

[2025-11-18 22:36:25] 🔗 HTTPS 連線
  目的 IP: 142.250.77.14 (Port: 443)
  推測服務: Google (YouTube/Gmail/Maps)
  域名: youtube.com
  來源: 192.168.0.156
----------------------------------------
```

## 🛡️ 安全性說明

### 影響範圍
- ✅ **只針對指定的目標 IP**
- ✅ **不影響其他裝置或網段**
- ✅ **不會對路由器造成永久破壞**

### 技術原理
- ARP 欺騙只修改記憶體中的快取
- 所有修改都是暫時性的
- 停止後自動恢復或重開機即可

### 可以看到
- ✅ 訪問的網站域名
- ✅ 連線的服務類型
- ✅ DNS 查詢
- ✅ HTTP 完整 URL

### 無法看到
- ❌ HTTPS 加密內容
- ❌ 網頁內容和影片
- ❌ 登入密碼
- ❌ 私密訊息

## 📚 文檔

- `SAFETY.md` - 詳細安全性說明
- `SUMMARY.txt` - 使用總結
- `QUICK_START.txt` - 快速指南
- `TROUBLESHOOTING.md` - 故障排除
- `TRAFFIC_MONITOR_GUIDE.md` - 詳細教學

## ⚠️ 法律聲明

**此工具僅供教育和授權測試使用**

未經授權監聽他人網路流量可能違反以下法律:
- 中華民國刑法第 358-360 條
- 個人資料保護法
- 電信法

使用者應自行承擔所有法律責任。

### 合法使用場景
- ✅ 在自己的網路環境中測試
- ✅ 對自己的裝置進行研究
- ✅ 教育和學習用途
- ✅ 獲得授權的安全測試

### 禁止行為
- ❌ 未經授權監聽他人網路
- ❌ 在公司或學校網路使用
- ❌ 用於非法目的

## 🔧 技術細節

### 工作原理
1. **ARP 欺騙** - 偽造 ARP 封包,成為中間人
2. **封包捕獲** - 使用 raw socket 捕獲封包
3. **協議解析** - 解析 IP, TCP, UDP, DNS, HTTP, TLS
4. **SNI 提取** - 從 TLS ClientHello 提取域名
5. **服務識別** - 根據 IP 範圍和反向 DNS 識別服務

### 限制
- 只能在同一子網路使用
- HTTPS 內容無法解密
- 需要 root 權限
- 可能被防火牆或 IDS 偵測

## 🛠️ 編譯與安裝

```bash
# 編譯所有程式
make

# 只編譯增強版
make traffic_monitor_enhanced

# 清理
make clean

# 安裝到系統 (可選)
sudo make install
```

## 📖 使用範例

### 範例 1: 監聽特定裝置
```bash
sudo ./full_monitor_enhanced.sh
# 預設監聽 192.168.0.156
```

### 範例 2: 自訂目標
編輯腳本中的變數:
```bash
INTERFACE="enp0s3"
GATEWAY="192.168.0.1"
TARGET="192.168.0.100"  # 修改這裡
```

### 範例 3: 查看日誌
```bash
# 查看所有記錄
cat traffic_*.log

# 搜尋特定網站
cat traffic_*.log | grep youtube

# 只看 DNS 查詢
cat traffic_*.log | grep "DNS"
```

## 🚨 故障排除

### 問題: 看不到流量
1. 確認 ARP 欺騙是否成功
2. 檢查 IP 轉發是否啟用
3. 在手機上清除 DNS 快取

### 問題: 程式異常終止
```bash
sudo ./emergency_restore.sh
```

### 問題: 手機無法上網
在手機上關閉 WiFi 5 秒,重新開啟

## 🤝 貢獻

歡迎提交 Issue 和 Pull Request!

## 📄 授權

此專案僅供教育用途,請遵守當地法律。

## 👨‍💻 作者

CodeRichen

## 🔗 相關連結

- GitHub: https://github.com/CodeRichen/MidMan
- Issues: https://github.com/CodeRichen/MidMan/issues

---

**⚠️ 警告: 請勿用於非法用途,使用者需自負法律責任**
