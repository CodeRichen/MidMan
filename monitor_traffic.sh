#!/bin/bash

# 這個腳本用於啟動流量監聽器(步驟 2)

INTERFACE="enp0s3"
TARGET="192.168.0.156"

echo "╔════════════════════════════════════════════════════════════╗"
echo "║     步驟 2: 流量監聽器                                     ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""

if [ "$EUID" -ne 0 ]; then 
    echo "❌ 請使用 sudo 執行此腳本"
    exit 1
fi

echo "⚠️  請確保你已經在另一個終端執行了 ARP 欺騙程式!"
echo "   如果還沒執行,請先執行: sudo ./start_monitor.sh"
echo ""
read -p "按 Enter 開始監聽流量..."

echo ""
echo "🔍 開始監聽 $TARGET 的流量..."
echo "   請在手機上打開網頁或 APP,就能看到流量"
echo ""

./traffic_monitor $INTERFACE $TARGET
