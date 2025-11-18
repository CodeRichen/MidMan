#!/bin/bash

echo "╔════════════════════════════════════════════════════════════╗"
echo "║     網路監聽環境檢查工具                                   ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""

INTERFACE="enp0s3"
GATEWAY="192.168.0.1"
TARGET="192.168.0.156"

echo "🔍 檢查 1: Root 權限"
if [ "$EUID" -eq 0 ]; then 
    echo "   ✓ 有 root 權限"
else
    echo "   ✗ 沒有 root 權限 (需要 sudo)"
fi
echo ""

echo "🔍 檢查 2: 網路介面"
if ip link show $INTERFACE > /dev/null 2>&1; then
    echo "   ✓ 介面 $INTERFACE 存在"
    STATE=$(ip link show $INTERFACE | grep "state" | awk '{print $9}')
    echo "   狀態: $STATE"
else
    echo "   ✗ 介面 $INTERFACE 不存在"
fi
echo ""

echo "🔍 檢查 3: IP 轉發狀態"
IP_FORWARD=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo "0")
if [ "$IP_FORWARD" = "1" ]; then
    echo "   ✓ IP 轉發已啟用"
else
    echo "   ✗ IP 轉發未啟用 (需要啟用才能監聽)"
fi
echo ""

echo "🔍 檢查 4: 目標裝置連線"
if ping -c 1 -W 2 $TARGET > /dev/null 2>&1; then
    echo "   ✓ 目標 $TARGET 在線"
else
    echo "   ✗ 目標 $TARGET 無法連線"
fi
echo ""

echo "🔍 檢查 5: 閘道連線"
if ping -c 1 -W 2 $GATEWAY > /dev/null 2>&1; then
    echo "   ✓ 閘道 $GATEWAY 在線"
else
    echo "   ✗ 閘道 $GATEWAY 無法連線"
fi
echo ""

echo "🔍 檢查 6: ARP 表"
echo "   目標裝置:"
TARGET_ARP=$(ip neigh show $TARGET 2>/dev/null)
if [ ! -z "$TARGET_ARP" ]; then
    echo "   $TARGET_ARP"
else
    echo "   ✗ 找不到目標的 ARP 項目"
fi
echo ""
echo "   閘道:"
GATEWAY_ARP=$(ip neigh show $GATEWAY 2>/dev/null)
if [ ! -z "$GATEWAY_ARP" ]; then
    echo "   $GATEWAY_ARP"
else
    echo "   ✗ 找不到閘道的 ARP 項目"
fi
echo ""

echo "🔍 檢查 7: 程式檔案"
if [ -f "./nidman" ]; then
    echo "   ✓ nidman 存在"
else
    echo "   ✗ nidman 不存在"
fi

if [ -f "./traffic_monitor" ]; then
    echo "   ✓ traffic_monitor 存在"
else
    echo "   ✗ traffic_monitor 不存在"
fi
echo ""

echo "════════════════════════════════════════════════════════════"
echo "📊 總結"
echo "════════════════════════════════════════════════════════════"

READY=true

if [ "$EUID" -ne 0 ]; then
    echo "❌ 需要 root 權限"
    READY=false
fi

if ! ip link show $INTERFACE > /dev/null 2>&1; then
    echo "❌ 網路介面不存在"
    READY=false
fi

if ! ping -c 1 -W 2 $TARGET > /dev/null 2>&1; then
    echo "❌ 目標裝置未連線"
    READY=false
fi

if [ ! -f "./nidman" ] || [ ! -f "./traffic_monitor" ]; then
    echo "❌ 程式檔案缺失,需要執行 make"
    READY=false
fi

if $READY; then
    echo "✅ 所有檢查通過!"
    echo ""
    echo "🚀 可以開始監聽了:"
    echo "   sudo ./full_monitor.sh"
else
    echo ""
    echo "⚠️  請修正上述問題後再試"
fi
echo ""
