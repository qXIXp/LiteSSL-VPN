#include <iostream>
#include <string>
#include <memory>
#include <cstring>
#include <cstdlib>
#include <cerrno>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>

namespace VPNClient {
    // 配置常量
    namespace Config {
        const std::string CERT_DIR = "./cert/";
        const std::string CLIENT_CERT = CERT_DIR + "client.crt";
        const std::string CLIENT_KEY = CERT_DIR + "client.key";
        const std::string CA_CERT = CERT_DIR + "ca.crt";
        const int SERVER_PORT = 7789;
        const std::string DEFAULT_SERVER = "VPN-Server-xujiangchuan";
        const int BUFFER_SIZE = 2000;
        const std::string VIRTUAL_NETWORK = "192.168.53.";
        const std::string TARGET_NETWORK = "192.168.60.0/24";
    }

    // 错误处理宏
    #define CHECK_NULL(ptr, msg) \
        if ((ptr) == nullptr) { \
            std::cerr << "[ERROR] " << (msg) << std::endl; \
            std::exit(1); \
        }

    #define CHECK_ERROR(ret, msg) \
        if ((ret) == -1) { \
            std::cerr << "[ERROR] " << (msg) << ": " << strerror(errno) << std::endl; \
            std::exit(1); \
        }

    #define CHECK_SSL_ERROR(ret) \
        if ((ret) < 1) { \
            std::cerr << "[SSL ERROR] "; \
            ERR_print_errors_fp(stderr); \
            std::exit(2); \
        }

    // SSL管理器
    class SSLManager {
    private:
        SSL_CTX* ssl_context;
        SSL* ssl_connection;
        
        static int VerifyCertificateCallback(int preverify_status, X509_STORE_CTX* store_context) {
            char subject_buffer[256];
            X509* certificate = X509_STORE_CTX_get_current_cert(store_context);
            
            X509_NAME_oneline(X509_get_subject_name(certificate), subject_buffer, sizeof(subject_buffer));
            std::cout << "[SSL] Certificate Subject: " << subject_buffer << std::endl;
            
            // 获取证书的有效期信息
            ASN1_TIME* not_before = X509_get_notBefore(certificate);
            ASN1_TIME* not_after = X509_get_notAfter(certificate);
            
            // 创建 BIO 对象用于打印时间
            BIO* bio_out = BIO_new_fp(stdout, BIO_NOCLOSE);
            if (bio_out) {
                std::cout << "[SSL] Certificate Valid From: ";
                ASN1_TIME_print(bio_out, not_before);
                std::cout << std::endl;
                
                std::cout << "[SSL] Certificate Valid Until: ";
                ASN1_TIME_print(bio_out, not_after);
                std::cout << std::endl;
                
                BIO_free(bio_out);
            }
            
            if (preverify_status == 1) {
                std::cout << "[SSL] Certificate verification successful" << std::endl;
            } else {
                int error_code = X509_STORE_CTX_get_error(store_context);
                
                // 检查证书过期错误
                if (error_code == X509_V_ERR_CERT_HAS_EXPIRED) {
                    std::cerr << "\n=========================================" << std::endl;
                    std::cerr << "    !!! CERTIFICATE EXPIRED !!!" << std::endl;
                    std::cerr << "=========================================" << std::endl;
                    std::cerr << "[SSL ERROR] 服务器证书已过期！" << std::endl;
                    std::cerr << "[SSL ERROR] The server certificate has expired!" << std::endl;
                    std::cerr << "[SSL ERROR] 证书验证失败: " 
                             << X509_verify_cert_error_string(error_code) << std::endl;
                    std::cerr << "=========================================" << std::endl;
                    return 0;  // 拒绝连接
                }
                
                // 检查证书还未生效的错误
                if (error_code == X509_V_ERR_CERT_NOT_YET_VALID) {
                    std::cerr << "\n=========================================" << std::endl;
                    std::cerr << "    !!! CERTIFICATE NOT YET VALID !!!" << std::endl;
                    std::cerr << "=========================================" << std::endl;
                    std::cerr << "[SSL ERROR] 服务器证书尚未生效！" << std::endl;
                    std::cerr << "[SSL ERROR] The server certificate is not yet valid!" << std::endl;
                    std::cerr << "[SSL ERROR] 证书验证失败: " 
                             << X509_verify_cert_error_string(error_code) << std::endl;
                    std::cerr << "=========================================" << std::endl;
                    return 0;  // 拒绝连接
                }
                
                // 如果是自签名证书链，可以选择忽略
                if (error_code == X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN) {
                    std::cout << "[SSL] Ignoring self-signed certificate in chain" << std::endl;
                    return 1;
                }
                
                std::cerr << "[SSL] Certificate verification failed: " 
                         << X509_verify_cert_error_string(error_code) << std::endl;
            }
            return preverify_status;
        }
        
    public:
        SSLManager() : ssl_context(nullptr), ssl_connection(nullptr) {
            InitializeSSL();
        }
        
        ~SSLManager() {
            Cleanup();
        }
        
        bool ConnectToServer(const std::string& server_hostname, int server_port) {
            std::cout << "[SSL] Connecting to server " << server_hostname << ":" << server_port << std::endl;
            
            int tcp_socket = EstablishTCPConnection(server_hostname, server_port);
            if (tcp_socket < 0) {
                return false;
            }
            
            ssl_connection = SSL_new(ssl_context);
            CHECK_NULL(ssl_connection, "Failed to create SSL object");
            
            SSL_set_fd(ssl_connection, tcp_socket);
            
            // 设置服务器主机名验证
            X509_VERIFY_PARAM* verify_params = SSL_get0_param(ssl_connection);
            X509_VERIFY_PARAM_set1_host(verify_params, server_hostname.c_str(), 0);
            
            std::cout << "[SSL] Performing SSL handshake..." << std::endl;
            int ssl_connect_result = SSL_connect(ssl_connection);
            
            if (ssl_connect_result != 1) {
                int ssl_error = SSL_get_error(ssl_connection, ssl_connect_result);
                std::cerr << "\n[SSL ERROR] SSL连接失败！" << std::endl;
                std::cerr << "[SSL ERROR] SSL Error Code: " << ssl_error << std::endl;
                
                if (ssl_error == SSL_ERROR_SSL) {
                    unsigned long err;
                    std::cerr << "[SSL ERROR] OpenSSL错误详情：" << std::endl;
                    while ((err = ERR_get_error()) != 0) {
                        char err_buf[256];
                        ERR_error_string_n(err, err_buf, sizeof(err_buf));
                        std::cerr << "  - " << err_buf << std::endl;
                    }
                }
                
                std::cerr << "[SSL] 连接被拒绝，可能是证书验证失败。" << std::endl;
                close(tcp_socket);
                return false;
            }
            
            std::cout << "[SSL] Connection established successfully" << std::endl;
            std::cout << "[SSL] Using cipher: " << SSL_get_cipher(ssl_connection) << std::endl;
            
            return true;
        }
        
        SSL* GetConnection() const { return ssl_connection; }
        
    private:
        void InitializeSSL() {
            SSL_library_init();
            SSL_load_error_strings();
            OpenSSL_add_all_algorithms();
            
            const SSL_METHOD* method = SSLv23_client_method();
            ssl_context = SSL_CTX_new(method);
            CHECK_NULL(ssl_context, "Failed to create SSL context");
            
            // 配置证书验证 - 启用严格验证
            SSL_CTX_set_verify(ssl_context, SSL_VERIFY_PEER, VerifyCertificateCallback);
            
            // 设置证书验证深度
            SSL_CTX_set_verify_depth(ssl_context, 4);
            
            // 加载CA证书（如果有的话）
            if (access(Config::CA_CERT.c_str(), F_OK) == 0) {
                if (SSL_CTX_load_verify_locations(ssl_context, Config::CA_CERT.c_str(), nullptr) != 1) {
                    std::cerr << "[SSL] Warning: Failed to load CA certificate" << std::endl;
                }
            }
            
            // 加载客户端证书和私钥
            if (SSL_CTX_use_certificate_file(ssl_context, Config::CLIENT_CERT.c_str(), SSL_FILETYPE_PEM) <= 0) {
                std::cerr << "[SSL] Failed to load client certificate" << std::endl;
                ERR_print_errors_fp(stderr);
                std::exit(3);
            }
            
            if (SSL_CTX_use_PrivateKey_file(ssl_context, Config::CLIENT_KEY.c_str(), SSL_FILETYPE_PEM) <= 0) {
                std::cerr << "[SSL] Failed to load client private key" << std::endl;
                ERR_print_errors_fp(stderr);
                std::exit(4);
            }
            
            if (!SSL_CTX_check_private_key(ssl_context)) {
                std::cerr << "[SSL] Private key does not match certificate" << std::endl;
                std::exit(5);
            }
            
            std::cout << "[SSL] SSL client initialized successfully" << std::endl;
        }
        
        int EstablishTCPConnection(const std::string& hostname, int port) {
            struct hostent* host_entry = gethostbyname(hostname.c_str());
            CHECK_NULL(host_entry, "Failed to resolve hostname");
            
            int socket_fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            CHECK_ERROR(socket_fd, "Failed to create TCP socket");
            
            struct sockaddr_in server_address;
            std::memset(&server_address, 0, sizeof(server_address));
            server_address.sin_family = AF_INET;
            std::memcpy(&server_address.sin_addr.s_addr, host_entry->h_addr, host_entry->h_length);
            server_address.sin_port = htons(port);
            
            int connect_result = connect(socket_fd, (struct sockaddr*)&server_address, sizeof(server_address));
            CHECK_ERROR(connect_result, "Failed to connect to server");
            
            std::cout << "[NETWORK] TCP connection established to " 
                     << inet_ntoa(server_address.sin_addr) << ":" << port << std::endl;
            
            return socket_fd;
        }
        
        void Cleanup() {
            if (ssl_connection) {
                SSL_shutdown(ssl_connection);
                SSL_free(ssl_connection);
                ssl_connection = nullptr;
            }
            
            if (ssl_context) {
                SSL_CTX_free(ssl_context);
                ssl_context = nullptr;
            }
        }
    };

    // 认证管理器
    class AuthenticationManager {
    public:
        static bool AuthenticateWithServer(SSL* ssl_connection) {
            std::cout << "[AUTH] Starting authentication process..." << std::endl;
            
            char message_buffer[Config::BUFFER_SIZE];
            
            // 获取用户名提示
            int bytes_received = SSL_read(ssl_connection, message_buffer, Config::BUFFER_SIZE);
            if (bytes_received <= 0) {
                std::cerr << "[AUTH] Failed to receive username prompt" << std::endl;
                return false;
            }
            message_buffer[bytes_received] = '\0';
            
            std::cout << message_buffer;
            std::string username;
            std::cin >> username;
            std::cin.ignore();
            
            SSL_write(ssl_connection, username.c_str(), username.length() + 1);
            
            // 获取密码提示
            bytes_received = SSL_read(ssl_connection, message_buffer, Config::BUFFER_SIZE);
            if (bytes_received <= 0) {
                std::cerr << "[AUTH] Failed to receive password prompt" << std::endl;
                return false;
            }
            message_buffer[bytes_received] = '\0';
            
            // 检查是否有错误信息
            if (std::strcmp(message_buffer, "User not found in system") == 0) {
                std::cout << "[AUTH] Authentication failed: User not found" << std::endl;
                return false;
            }
            
            std::cout << message_buffer;
            std::string password;
            std::cin >> password;
            std::cin.ignore();
            
            SSL_write(ssl_connection, password.c_str(), password.length() + 1);
            
            // 获取认证结果
            bytes_received = SSL_read(ssl_connection, message_buffer, Config::BUFFER_SIZE);
            if (bytes_received <= 0) {
                std::cerr << "[AUTH] Failed to receive authentication result" << std::endl;
                return false;
            }
            message_buffer[bytes_received] = '\0';
            
            if (std::strcmp(message_buffer, "Authentication successful\n") != 0) {
                std::cout << "[AUTH] Authentication failed: " << message_buffer << std::endl;
                return false;
            }
            
            std::cout << "[AUTH] Authentication successful!" << std::endl;
            return true;
        }
    };

    // TUN设备管理器
    class TUNDeviceManager {
    public:
        static int CreateTUNDevice(int client_ip_address) {
            struct ifreq interface_request;
            std::memset(&interface_request, 0, sizeof(interface_request));
            interface_request.ifr_flags = IFF_TUN | IFF_NO_PI;
            
            int tun_fd = open("/dev/net/tun", O_RDWR);
            if (tun_fd < 0) {
                std::cerr << "[TUN] Failed to open TUN device: " << strerror(errno) << std::endl;
                return -1;
            }
            
            if (ioctl(tun_fd, TUNSETIFF, &interface_request) < 0) {
                std::cerr << "[TUN] Failed to configure TUN interface: " << strerror(errno) << std::endl;
                close(tun_fd);
                return -1;
            }
            
            // 配置TUN接口
            ConfigureTUNInterface(interface_request.ifr_name, client_ip_address);
            
            std::cout << "[TUN] Created TUN device: " << interface_request.ifr_name 
                     << " with IP: " << Config::VIRTUAL_NETWORK << client_ip_address << std::endl;
            
            return tun_fd;
        }
        
    private:
        static void ConfigureTUNInterface(const char* interface_name, int client_ip) {
            char command_buffer[128];
            int tun_id = std::atoi(interface_name + 3);  // 从"tunX"中提取ID
            
            // 配置TUN接口IP地址
            std::snprintf(command_buffer, sizeof(command_buffer),
                         "sudo ifconfig %s %s%d/24 up",
                         interface_name, Config::VIRTUAL_NETWORK.c_str(), client_ip);
            ExecuteSystemCommand(command_buffer);
            
            // 添加目标网络路由
            std::snprintf(command_buffer, sizeof(command_buffer),
                         "route add -net %s %s",
                         Config::TARGET_NETWORK.c_str(), interface_name);
            ExecuteSystemCommand(command_buffer);
        }
        
        static void ExecuteSystemCommand(const std::string& command) {
            std::cout << "[SYSTEM] Executing: " << command << std::endl;
            std::system(command.c_str());
        }
    };

    // VPN客户端
    class VPNClient {
    private:
        SSLManager ssl_manager;
        int tun_device_fd;
        bool connected;
        
    public:
        VPNClient() : tun_device_fd(-1), connected(false) {}
        
        bool Connect(const std::string& server_hostname, int server_port) {
            std::cout << "[CLIENT] Connecting to VPN server..." << std::endl;
            
            if (!ssl_manager.ConnectToServer(server_hostname, server_port)) {
                std::cerr << "[CLIENT] Failed to establish SSL connection" << std::endl;
                return false;
            }
            
            SSL* ssl_connection = ssl_manager.GetConnection();
            if (!ssl_connection) {
                std::cerr << "[CLIENT] No SSL connection available" << std::endl;
                return false;
            }
            
            if (!AuthenticationManager::AuthenticateWithServer(ssl_connection)) {
                std::cerr << "[CLIENT] Authentication failed" << std::endl;
                return false;
            }
            
            int client_ip_address = GetAssignedIPAddress(ssl_connection);
            if (client_ip_address <= 0) {
                std::cerr << "[CLIENT] Failed to get assigned IP address" << std::endl;
                return false;
            }
            
            tun_device_fd = TUNDeviceManager::CreateTUNDevice(client_ip_address);
            if (tun_device_fd < 0) {
                std::cerr << "[CLIENT] Failed to create TUN device" << std::endl;
                return false;
            }
            
            connected = true;
            std::cout << "[CLIENT] VPN connection established successfully!" << std::endl;
            std::cout << "[CLIENT] Assigned IP: " << Config::VIRTUAL_NETWORK << client_ip_address << std::endl;
            
            return true;
        }
        
        void StartDataForwarding() {
            if (!connected) {
                std::cerr << "[FORWARD] Not connected to server" << std::endl;
                return;
            }
            
            std::cout << "[FORWARD] Starting data forwarding..." << std::endl;
            
            SSL* ssl_connection = ssl_manager.GetConnection();
            char data_buffer[Config::BUFFER_SIZE];
            fd_set read_set;
            
            while (connected) {
                FD_ZERO(&read_set);
                FD_SET(SSL_get_fd(ssl_connection), &read_set);
                FD_SET(tun_device_fd, &read_set);
                
                int select_result = select(FD_SETSIZE, &read_set, nullptr, nullptr, nullptr);
                if (select_result < 0) {
                    std::cerr << "[FORWARD] Select error: " << strerror(errno) << std::endl;
                    break;
                }
                
                // 从TUN设备读取并转发到服务器
                if (FD_ISSET(tun_device_fd, &read_set)) {
                    std::memset(data_buffer, 0, sizeof(data_buffer));
                    int bytes_read = read(tun_device_fd, data_buffer, Config::BUFFER_SIZE);
                    
                    if (bytes_read > 0) {
                        SSL_write(ssl_connection, data_buffer, bytes_read);
                    }
                }
                
                // 从服务器读取并转发到TUN设备
                if (FD_ISSET(SSL_get_fd(ssl_connection), &read_set)) {
                    std::memset(data_buffer, 0, sizeof(data_buffer));
                    int bytes_read = SSL_read(ssl_connection, data_buffer, Config::BUFFER_SIZE);
                    
                    if (bytes_read == 0) {
                        std::cout << "[FORWARD] Connection closed by server" << std::endl;
                        connected = false;
                        break;
                    } else if (bytes_read > 0) {
                        write(tun_device_fd, data_buffer, bytes_read);
                    }
                }
            }
            
            Cleanup();
        }
        
        void Disconnect() {
            connected = false;
            Cleanup();
            std::cout << "[CLIENT] Disconnected from VPN server" << std::endl;
        }
        
    private:
        int GetAssignedIPAddress(SSL* ssl_connection) {
            char ip_buffer[Config::BUFFER_SIZE];
            int bytes_received = SSL_read(ssl_connection, ip_buffer, Config::BUFFER_SIZE);
            
            if (bytes_received <= 0) {
                std::cerr << "[NETWORK] Failed to receive assigned IP address" << std::endl;
                return -1;
            }
            
            ip_buffer[bytes_received] = '\0';
            int client_ip = std::atoi(ip_buffer);
            
            std::cout << "[NETWORK] Received assigned IP: " 
                     << Config::VIRTUAL_NETWORK << client_ip << "/24" << std::endl;
            
            return client_ip;
        }
        
        void Cleanup() {
            if (tun_device_fd >= 0) {
                close(tun_device_fd);
                tun_device_fd = -1;
            }
            
            connected = false;
        }
    };
}

int main(int argc, char* argv[]) {
    std::cout << "=========================================" << std::endl;
    std::cout << "        VPN Client Starting Up          " << std::endl;
    std::cout << "=========================================" << std::endl;
    
    // 解析命令行参数
    std::string server_hostname = VPNClient::Config::DEFAULT_SERVER;
    int server_port = VPNClient::Config::SERVER_PORT;
    
    if (argc > 1) {
        server_hostname = argv[1];
    }
    
    if (argc > 2) {
        server_port = std::atoi(argv[2]);
    }
    
    std::cout << "[CONFIG] Server: " << server_hostname << ":" << server_port << std::endl;
    
    try {
        VPNClient::VPNClient client;
        
        if (!client.Connect(server_hostname, server_port)) {
            std::cerr << "[MAIN] Failed to connect to VPN server" << std::endl;
            return 1;
        }
        
        std::cout << "\n=========================================" << std::endl;
        std::cout << "    VPN Connection Established!          " << std::endl;
        std::cout << "    Press Ctrl+C to disconnect           " << std::endl;
        std::cout << "=========================================" << std::endl;
        
        // 开始数据转发
        client.StartDataForwarding();
        
    } catch (const std::exception& e) {
        std::cerr << "[MAIN] Exception: " << e.what() << std::endl;
        return 1;
    }
    
    return 0;
}
