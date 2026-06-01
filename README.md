# LiteSSL-VPN
一个使用 C++、OpenSSL 和 Linux TUN 设备实现的轻量级VPN项目，支持系统级 shadow 身份认证和自定义 IP 数据包异步转发。

## 项目概述
本项目是一个轻量级的、基于客户端-服务端架构的 C++ VPN 实现。它通过 TLS/SSL 套接字通信建立安全隧道，并利用 Linux TUN 设备 (`/dev/net/tun`) 在客户端和目标网络之间路由和转发网络数据包。服务端直接使用 Linux 系统的底层凭据来进行身份验证。

## 架构与特性
* **安全套接字通信：** 使用 OpenSSL 进行严格的基于证书的身份验证（验证服务端身份）和加密的数据传输。
* **虚拟网络接口：** 动态创建、配置和管理 Linux TUN 设备，以拦截和注入底层的 IP 数据包。
* **系统级身份验证：** 服务端直接读取 Linux 的 shadow 密码文件 (`/etc/shadow`) 来验证客户端的登录凭据。
* **异步数据转发：** 利用 I/O 多路复用技术 (`select`)，在物理网络套接字和虚拟 TUN 接口之间进行高效的、非阻塞的双向数据包转发。
* **动态路由分配：** 在 SSL 握手成功后，自动为客户端分配虚拟 IP 地址（例如 `192.168.53.x`）并自动配置系统路由表。

## 环境要求

### 运行环境
* **操作系统：** Linux（内核需支持 TUN/TAP 模块，并包含标准网络工具如 `ifconfig` 和 `route`）。
* **权限要求：** 客户端和服务端都**严格需要** `root` 权限运行（用于创建 TUN 设备、修改系统路由表以及读取 `/etc/shadow` 文件）。

### 依赖库
* GCC / G++ (支持 C++11 或更高版本)
* OpenSSL 库 (`libssl-dev` 或 `openssl-devel`)
* Pthread 库
* Crypt 库



2. 编译服务端：

```bash
g++ vpnserver.cpp -o vpnserver -lssl -lcrypto -lpthread -lcrypt

```

3. 编译客户端：

```bash
g++ vpnclient.cpp -o vpnclient -lssl -lcrypto

```

## 配置与证书生成

本项目需要标准的 X.509 证书来进行 SSL 握手验证。默认情况下，代码会在可执行文件同级目录的 `./cert/` 文件夹中读取证书。

在运行程序前，请创建该目录并生成必要的测试证书：

```bash
mkdir cert
cd cert

# 1. 生成 CA 根证书
openssl req -x509 -nodes -days 365 -newkey rsa:2048 -keyout ca.key -out ca.crt

# 2. 生成服务端证书，并使用 CA 签名
openssl req -nodes -newkey rsa:2048 -keyout server.key -out server.csr
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 365

# 3. 生成客户端证书，并使用 CA 签名
openssl req -nodes -newkey rsa:2048 -keyout client.key -out client.csr
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out client.crt -days 365

```

*注意：在生成服务端证书时，请确保“Common Name” (CN) 字段与客户端代码中连接的主机名完全匹配（代码默认值为 `VPN-Server-xujiangchuan`）。如果不匹配，请修改 `vpnclient.cpp` 中的 `DEFAULT_SERVER` 常量后重新编译。*

## 使用说明

### 运行服务端

服务端必须以 root 身份运行，以便具备读取 `/etc/shadow` 和配置虚拟网卡的权限。

```bash
sudo ./vpnserver

```

### 运行客户端

客户端同样需要 root 权限来拉起本地的 TUN 接口并修改本地路由。

```bash
# 连接到默认配置的服务端
sudo ./vpnclient

# 或者指定服务端的 IP 和端口
sudo ./vpnclient <server_ip> <port>

```

当终端出现提示时，请输入目标服务端所在 Linux 系统中真实存在的用户名和密码。身份验证通过后，系统将分配虚拟 IP 并自动开始数据转发。

## 项目结构

* `vpnserver.cpp`: 服务端主守护程序，负责处理多个客户端的 SSL 并发连接、shadow 系统身份验证以及中心化的数据包路由。
* `vpnclient.cpp`: 客户端程序，负责发起 SSL 握手、协商路由表配置以及通过本地 TUN 设备捕获和转发数据。
* `cert/`: 用于存放 CA 证书、服务端和客户端 SSL 密钥对的目录（运行前需手动生成）。
