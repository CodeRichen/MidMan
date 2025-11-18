# NIDMAN - 網路中間人攻擊工具

## 🛡️ 安全保證

**✅ 只針對特定目標:**
- 只影響指定的 IP 地址 (如 192.168.0.156)
- **不會影響其他網段或裝置**

**✅ 不會造成永久破壞:**
- ARP 欺騙是暫時性的記憶體修改
- **不修改路由器韌體或設定**
- 停止程式後自動恢復

**✅ 內建安全機制:**
- 自動備份原始設定
- Ctrl+C 自動清理恢復
- 緊急恢復腳本 (`emergency_restore.sh`)

詳細安全說明請參考: **[SAFETY.md](SAFETY.md)**

---

## 功能說明
此工具使用 ARP 欺騙(ARP Spoofing)技術來阻斷目標裝置的網路連線。

## 原理
1. 持續向目標裝置發送偽造的 ARP 封包
2. 告訴目標裝置:「我(攻擊者)的 MAC 地址就是閘道的 MAC 地址」
3. 目標裝置會將所有要送往閘道的封包送給攻擊者
4. 攻擊者不轉發封包,導致目標失去網路連線

## 編譯
```bash
make
```

## 使用前準備

### 1. 找出你的網路介面
```bash
ip link show
# 或
ifconfig
```
常見的介面名稱: `eth0`, `wlan0`, `enp3s0` 等

### 2. 找出閘道 IP
```bash
ip route | grep default
# 或
route -n
```

### 3. 找出目標裝置的 MAC 地址
```bash
# 先 ping 目標
ping -c 1 192.168.0.137

# 然後查看 ARP 表
arp -a
# 或
ip neigh
```

## 使用方法
```bash
sudo ./nidman <interface> <gateway_ip> <target_ip> <target_mac>
```

### 範例
假設:
- 網路介面: `wlan0`
- 閘道 IP: `192.168.0.1`
- 目標 IP: `192.168.0.137`
- 目標 MAC: `a4:b2:c3:d4:e5:f6`

執行:
```bash
sudo ./nidman wlan0 192.168.0.1 192.168.0.137 a4:b2:c3:d4:e5:f6
```

## 停止攻擊
按 `Ctrl+C` 停止程式

## 恢復目標網路
停止程式後,目標裝置會在幾分鐘內自動恢復網路連線(ARP cache 過期後)

或者在目標裝置上手動清除 ARP cache:
- Linux: `sudo ip -s -s neigh flush all`
- Windows: `arp -d`
- macOS: `sudo arp -d -a`

## 注意事項
⚠️ **警告**:
1. 此工具僅供教育和授權測試使用
2. 未經授權對他人網路進行攻擊是違法的
3. 需要 root/sudo 權限執行
4. 請確保在自己的網路環境中測試

## 法律聲明
使用此工具進行未經授權的網路攻擊可能違反以下法律:
- 中華民國刑法第358條(無故入侵他人電腦罪)
- 中華民國刑法第359條(無故取得他人電腦資訊罪)
- 中華民國刑法第360條(妨害電腦使用罪)

使用者應自行承擔所有法律責任。

## 除錯技巧

### 檢查是否成功
在攻擊過程中,可以在目標裝置上檢查 ARP table:
```bash
arp -a
```
如果閘道的 MAC 地址變成攻擊者的 MAC 地址,表示攻擊成功。

### 常見問題
1. **權限不足**: 確保使用 `sudo` 執行
2. **找不到介面**: 使用 `ip link show` 確認介面名稱
3. **目標無反應**: 確認目標 MAC 地址正確

## 進階用法

### 啟用 IP 轉發(成為真正的中間人)
如果你想要監聽封包而不是阻斷連線:
```bash
# 啟用 IP 轉發
sudo sysctl -w net.ipv4.ip_forward=1

# 然後執行程式
sudo ./nidman ...
```

### 使用 iptables 阻擋特定流量
```bash
# 阻擋 HTTP 流量
sudo iptables -A FORWARD -p tcp --dport 80 -j DROP

# 阻擋 HTTPS 流量
sudo iptables -A FORWARD -p tcp --dport 443 -j DROP
```
