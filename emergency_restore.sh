#!/bin/bash

echo "╔════════════════════════════════════════════════════════════╗"
echo "║     🚨 緊急恢復腳本                                        ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""

if [ "$EUID" -ne 0 ]; then 
    echo "❌ 請使用 sudo 執行此腳本"
    exit 1
fi

INTERFACE="enp0s3"
GATEWAY="192.168.0.1"
TARGET="192.168.0.156"

echo "此腳本將執行以下恢復操作:"
echo ""
echo "1. 終止所有相關程式"
echo "2. 恢復 IP 轉發設定"
echo "3. 清除 ARP 快取"
echo "4. 觸發 ARP 更新"
echo ""
read -p "按 Enter 開始恢復..."
echo ""

# 1. 終止所有相關程式
echo "🛑 步驟 1: 終止所有相關程式"
killall -9 nidman 2>/dev/null && echo "   ✓ 已終止 nidman" || echo "   ℹ nidman 未運行"
killall -9 traffic_monitor 2>/dev/null && echo "   ✓ 已終止 traffic_monitor" || echo "   ℹ traffic_monitor 未運行"
sleep 1
echo ""

# 2. 恢復 IP 轉發
echo "🔧 步驟 2: 恢復 IP 轉發"
CURRENT_IP_FORWARD=$(cat /proc/sys/net/ipv4/ip_forward)
echo "   當前 IP 轉發: $CURRENT_IP_FORWARD"

echo 0 > /proc/sys/net/ipv4/ip_forward
echo "   ✓ 已設定 IP 轉發為 0 (禁用)"
echo ""

# 3. 清除本機 ARP 快取
echo "🧹 步驟 3: 清除 ARP 快取"
ip -s -s neigh flush all > /dev/null 2>&1
echo "   ✓ 已清除 ARP 快取"
sleep 1
echo ""

# 4. 觸發 ARP 更新
echo "🔄 步驟 4: 觸發 ARP 更新"
echo "   Ping 閘道..."
for i in {1..5}; do
    ping -c 1 -W 1 $GATEWAY > /dev/null 2>&1 && echo "     ✓ Ping $GATEWAY 成功 ($i/5)" || echo "     ✗ Ping $GATEWAY 失敗 ($i/5)"
    sleep 0.5
done
echo ""

echo "   Ping 目標..."
for i in {1..5}; do
    ping -c 1 -W 1 $TARGET > /dev/null 2>&1 && echo "     ✓ Ping $TARGET 成功 ($i/5)" || echo "     ✗ Ping $TARGET 失敗 ($i/5)"
    sleep 0.5
done
echo ""

# 5. 顯示當前狀態
echo "📊 步驟 5: 驗證恢復狀態"
echo ""
echo "   IP 轉發狀態:"
IP_FORWARD=$(cat /proc/sys/net/ipv4/ip_forward)
if [ "$IP_FORWARD" = "0" ]; then
    echo "     ✓ IP 轉發: 已禁用 (正常)"
else
    echo "     ⚠ IP 轉發: 已啟用"
fi
echo ""

echo "   ARP 表狀態:"
echo "   閘道 ($GATEWAY):"
GATEWAY_ARP=$(ip neigh show $GATEWAY 2>/dev/null)
if [ ! -z "$GATEWAY_ARP" ]; then
    echo "     $GATEWAY_ARP"
else
    echo "     ℹ 未找到 ARP 項目"
fi
echo ""

echo "   目標 ($TARGET):"
TARGET_ARP=$(ip neigh show $TARGET 2>/dev/null)
if [ ! -z "$TARGET_ARP" ]; then
    echo "     $TARGET_ARP"
else
    echo "     ℹ 未找到 ARP 項目"
fi
echo ""

# 6. 連線測試
echo "🔍 步驟 6: 連線測試"
echo "   測試閘道連線..."
if ping -c 2 -W 2 $GATEWAY > /dev/null 2>&1; then
    echo "   ✓ 閘道連線正常"
else
    echo "   ✗ 閘道連線失敗"
fi

echo "   測試目標連線..."
if ping -c 2 -W 2 $TARGET > /dev/null 2>&1; then
    echo "   ✓ 目標連線正常"
else
    echo "   ⚠ 目標連線失敗 (可能裝置離線或關閉)"
fi
echo ""

echo "════════════════════════════════════════════════════════════"
echo "✅ 恢復完成!"
echo ""
echo "📱 在目標裝置 (手機) 上:"
echo "   1. 關閉 WiFi,等待 5 秒"
echo "   2. 重新開啟 WiFi"
echo "   3. 測試上網功能"
echo ""
echo "🖥️  在路由器上 (如果仍有問題):"
echo "   重新開機路由器即可完全恢復"
echo ""
echo "💡 如果問題持續:"
echo "   • 重新開機所有裝置"
echo "   • 檢查是否有其他 ARP 欺騙程式運行"
echo "   • 查看 SAFETY.md 了解更多資訊"
echo ""
