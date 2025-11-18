#!/bin/bash

echo "=== 網路資訊收集工具 ==="
echo ""

# 1. 顯示網路介面
echo "1. 你的網路介面:"
echo "-------------------"
ip link show | grep -E "^[0-9]+:" | awk '{print $2}' | sed 's/://' | grep -v "lo"
echo ""

# 2. 顯示預設閘道
echo "2. 你的閘道 IP:"
echo "-------------------"
ip route | grep default | awk '{print $3}'
echo ""

# 3. 顯示本機 IP
echo "3. 你的 IP 地址:"
echo "-------------------"
ip addr show | grep "inet " | grep -v "127.0.0.1" | awk '{print $2}' | cut -d'/' -f1
echo ""

# 4. 顯示 ARP 表
echo "4. 區域網路上的裝置 (ARP Table):"
echo "-------------------"
echo "先掃描網路..."

# 取得網段
GATEWAY=$(ip route | grep default | awk '{print $3}')
NETWORK=$(echo $GATEWAY | cut -d'.' -f1-3)

# ping 整個網段 (背景執行)
for i in {1..254}; do
    ping -c 1 -W 1 ${NETWORK}.$i > /dev/null 2>&1 &
done

# 等待 ping 完成
sleep 3

# 顯示 ARP 表
echo ""
echo "IP 地址          MAC 地址              狀態"
echo "------------------------------------------------"
ip neigh | grep -v "FAILED" | awk '{printf "%-16s %-20s %s\n", $1, $5, $6}'
echo ""

echo "=== 使用說明 ==="
echo "找到目標 IP (192.168.0.137) 對應的 MAC 地址後,使用以下命令:"
echo ""
echo "sudo ./nidman <網路介面> <閘道IP> 192.168.0.137 <目標MAC>"
echo ""
echo "範例:"
INTERFACE=$(ip link show | grep -E "^[0-9]+:" | awk '{print $2}' | sed 's/://' | grep -v "lo" | head -n1)
echo "sudo ./nidman $INTERFACE $GATEWAY 192.168.0.137 aa:bb:cc:dd:ee:ff"
echo ""
