#!/bin/bash
# 证书生成脚本
# 使用方法: ./generate_cert.sh <你的姓名>

if [ -z "$1" ]; then
    echo "使用方法: $0 <你的姓名>"
    echo "示例: $0 YourName"
    echo "注意: 证书CN将设置为 'VPN-Server-YourName'"
    exit 1
fi

NAME="$1"
CERT_DIR="cert"
mkdir -p $CERT_DIR

echo "=== 为 $NAME 生成证书 ==="
echo "服务器证书CN将设置为: VPN-Server-$NAME"

# 1. 生成自签名CA证书
echo "1. 生成CA证书..."
openssl req -new -x509 -days 365 -keyout $CERT_DIR/ca.key -out $CERT_DIR/ca.crt \
    -subj "/C=CN/ST=Hubei/L=Wuhan/O=HUST/OU=Cybersecurity/CN=HUST-VPN-CA-$NAME" \
    -passout pass:dees

# 2. 生成服务器密钥对
echo "2. 生成服务器密钥..."
openssl genrsa -des3 -out $CERT_DIR/server.key -passout pass:dees 2048
openssl rsa -in $CERT_DIR/server.key -out $CERT_DIR/server.key.nopass -passin pass:dees
mv $CERT_DIR/server.key.nopass $CERT_DIR/server.key

# 3. 生成服务器证书请求 - 使用主机名作为CN
echo "3. 生成服务器证书请求..."
openssl req -new -key $CERT_DIR/server.key -out $CERT_DIR/server.csr \
    -subj "/C=CN/ST=Hubei/L=Wuhan/O=HUST/OU=Cybersecurity/CN=VPN-Server-$NAME"

# 4. 用CA签名服务器证书
echo "4. 签名服务器证书..."
openssl x509 -req -days 365 -in $CERT_DIR/server.csr -CA $CERT_DIR/ca.crt \
    -CAkey $CERT_DIR/ca.key -CAcreateserial -out $CERT_DIR/server.crt \
    -passin pass:dees

# 5. 生成客户端密钥对（可选）
echo "5. 生成客户端证书（可选）..."
openssl genrsa -des3 -out $CERT_DIR/client.key -passout pass:dees 2048
openssl rsa -in $CERT_DIR/client.key -out $CERT_DIR/client.key.nopass -passin pass:dees
mv $CERT_DIR/client.key.nopass $CERT_DIR/client.key

openssl req -new -key $CERT_DIR/client.key -out $CERT_DIR/client.csr \
    -subj "/C=CN/ST=Hubei/L=Wuhan/O=HUST/OU=Cybersecurity/CN=VPN-Client-$NAME"

openssl x509 -req -days 365 -in $CERT_DIR/client.csr -CA $CERT_DIR/ca.crt \
    -CAkey $CERT_DIR/ca.key -CAcreateserial -out $CERT_DIR/client.crt \
    -passin pass:dees

echo "=== 证书生成完成 ==="
echo "CA证书:         $CERT_DIR/ca.crt"
echo "服务器证书:     $CERT_DIR/server.crt"
echo "服务器私钥:     $CERT_DIR/server.key"
echo "客户端证书:     $CERT_DIR/client.crt"
echo "客户端私钥:     $CERT_DIR/client.key"
echo ""
echo "重要: 需要在客户端机器的 /etc/hosts 中添加:"
echo "      10.0.2.8 VPN-Server-$NAME"
echo ""
echo "使用方法:"
echo "  服务器: sudo ./vpnserver certs/ca.crt certs/server.crt certs/server.key 55555"
echo "  客户端: sudo ./vpnclient VPN-Server-$NAME 55555 seed dees certs/ca.crt"
