#include <iostream>
#include <string>
#include <memory>
#include <thread>
#include <mutex>
#include <vector>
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
#include <shadow.h>
#include <crypt.h>
#include <pthread.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

namespace VPN {
    // 配置常量
    namespace Config {
        const std::string CERT_DIR = "./cert/";
        const std::string SERVER_CERT = CERT_DIR + "server.crt";
        const std::string SERVER_KEY = CERT_DIR + "server.key";
        const std::string CA_CERT = CERT_DIR + "ca.crt";
        const int SERVER_PORT = 7789;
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
        if ((ret) == -1) { \
            std::cerr << "[SSL ERROR] "; \
            ERR_print_errors_fp(stderr); \
            std::exit(2); \
        }

    // SSL上下文管理器
    class SSLContextManager {
    private:
        SSL_CTX* context;
        
        static int VerifyCertificateCallback(int preverify_status, X509_STORE_CTX* store_context) {
            char subject_buffer[256];
            X509* certificate = X509_STORE_CTX_get_current_cert(store_context);
            
            X509_NAME_oneline(X509_get_subject_name(certificate), subject_buffer, sizeof(subject_buffer));
            std::cout << "[SSL] Certificate Subject: " << subject_buffer << std::endl;
            
            if (preverify_status == 1) {
                std::cout << "[SSL] Certificate verification successful" << std::endl;
            } else {
                int error_code = X509_STORE_CTX_get_error(store_context);
                std::cerr << "[SSL] Certificate verification failed: " 
                         << X509_verify_cert_error_string(error_code) << std::endl;
            }
            return preverify_status;
        }
        
    public:
        SSLContextManager() : context(nullptr) {
            // 初始化OpenSSL库
            SSL_library_init();
            SSL_load_error_strings();
            OpenSSL_add_all_algorithms();
            
            // 创建SSL上下文
            const SSL_METHOD* method = SSLv23_server_method();
            context = SSL_CTX_new(method);
            CHECK_NULL(context, "Failed to create SSL context");
            
            // 配置证书验证
            SSL_CTX_set_verify(context, SSL_VERIFY_PEER, VerifyCertificateCallback);
            SSL_CTX_load_verify_locations(context, Config::CA_CERT.c_str(), nullptr);
            
            // 加载服务器证书和私钥
            if (SSL_CTX_use_certificate_file(context, Config::SERVER_CERT.c_str(), SSL_FILETYPE_PEM) <= 0) {
                std::cerr << "[SSL] Failed to load server certificate" << std::endl;
                ERR_print_errors_fp(stderr);
                std::exit(3);
            }
            
            if (SSL_CTX_use_PrivateKey_file(context, Config::SERVER_KEY.c_str(), SSL_FILETYPE_PEM) <= 0) {
                std::cerr << "[SSL] Failed to load server private key" << std::endl;
                ERR_print_errors_fp(stderr);
                std::exit(4);
            }
            
            if (!SSL_CTX_check_private_key(context)) {
                std::cerr << "[SSL] Private key does not match certificate" << std::endl;
                std::exit(5);
            }
            
            std::cout << "[SSL] SSL context initialized successfully" << std::endl;
        }
        
        ~SSLContextManager() {
            if (context) {
                SSL_CTX_free(context);
                context = nullptr;
            }
        }
        
        SSL_CTX* GetContext() const { return context; }
    };

    // TUN设备管理器
    class TUNDeviceManager {
    private:
        static std::mutex device_mutex;
        
    public:
        static int CreateTUNDevice(int* client_ip_address) {
            struct ifreq interface_request;
            std::memset(&interface_request, 0, sizeof(interface_request));
            interface_request.ifr_flags = IFF_TUN | IFF_NO_PI;
            
            // 使用互斥锁保护设备创建
            std::lock_guard<std::mutex> lock(device_mutex);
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
            
            // 解析TUN接口ID
            std::string interface_name(interface_request.ifr_name);
            int tun_id = std::atoi(interface_name.substr(3).c_str());
            
            if (tun_id >= 127) {
                std::cerr << "[TUN] Maximum number of clients (127) exceeded" << std::endl;
                close(tun_fd);
                return -1;
            }
            
            // 配置TUN接口和路由
            ConfigureTUNInterface(tun_id);
            
            // 客户端虚拟IP = TUN ID + 127
            if (client_ip_address) {
                *client_ip_address = tun_id + 127;
            }
            
            std::cout << "[TUN] Created TUN device: " << interface_name 
                     << " with client IP: " << Config::VIRTUAL_NETWORK << (tun_id + 127) << std::endl;
            
            return tun_fd;
        }
        
    private:
        static void ConfigureTUNInterface(int tun_id) {
            char command_buffer[128];
            
            // 配置TUN接口
            std::snprintf(command_buffer, sizeof(command_buffer),
                         "sudo ifconfig tun%d %s%d/24 up",
                         tun_id, Config::VIRTUAL_NETWORK.c_str(), tun_id + 1);
            ExecuteSystemCommand(command_buffer);
            
            // 添加客户端路由
            std::snprintf(command_buffer, sizeof(command_buffer),
                         "route add -host %s%d tun%d",
                         Config::VIRTUAL_NETWORK.c_str(), tun_id + 127, tun_id);
            ExecuteSystemCommand(command_buffer);
            
            // 启用IP转发
            ExecuteSystemCommand("sudo sysctl net.ipv4.ip_forward=1");
        }
        
        static void ExecuteSystemCommand(const std::string& command) {
            std::cout << "[SYSTEM] Executing: " << command << std::endl;
            std::system(command.c_str());
        }
    };

    std::mutex TUNDeviceManager::device_mutex;

    // 客户端连接处理器
    class ClientConnectionHandler {
    private:
        SSL* ssl_connection;
        int client_socket;
        int tun_device_fd;
        
    public:
        ClientConnectionHandler(SSL* ssl, int socket) 
            : ssl_connection(ssl), client_socket(socket), tun_device_fd(-1) {}
        
        ~ClientConnectionHandler() {
            Cleanup();
        }
        
        void Process() {
            if (!AuthenticateUser()) {
                std::cerr << "[AUTH] Authentication failed for client" << std::endl;
                return;
            }
            
            int client_ip_address;
            tun_device_fd = TUNDeviceManager::CreateTUNDevice(&client_ip_address);
            
            if (tun_device_fd < 0) {
                std::cerr << "[TUN] Failed to create TUN device" << std::endl;
                return;
            }
            
            SendClientIPAddress(client_ip_address);
            StartDataForwarding();
        }
        
    private:
        bool AuthenticateUser() {
            const std::string username_prompt = "Please enter your username: ";
            SSL_write(ssl_connection, username_prompt.c_str(), username_prompt.length() + 1);
            
            char username_buffer[Config::BUFFER_SIZE];
            int username_length = SSL_read(ssl_connection, username_buffer, Config::BUFFER_SIZE);
            
            if (username_length <= 0) {
                std::cerr << "[AUTH] Failed to read username" << std::endl;
                return false;
            }
            
            username_buffer[username_length] = '\0';
            std::string username(username_buffer);
            
            struct spwd* password_entry = getspnam(username.c_str());
            if (!password_entry) {
                const std::string error_message = "User not found in system";
                std::cerr << "[AUTH] " << error_message << ": " << username << std::endl;
                SSL_write(ssl_connection, error_message.c_str(), error_message.length() + 1);
                return false;
            }
            
            const std::string password_prompt = "Please enter your password: ";
            SSL_write(ssl_connection, password_prompt.c_str(), password_prompt.length() + 1);
            
            char password_buffer[Config::BUFFER_SIZE];
            int password_length = SSL_read(ssl_connection, password_buffer, Config::BUFFER_SIZE);
            
            if (password_length <= 0) {
                std::cerr << "[AUTH] Failed to read password" << std::endl;
                return false;
            }
            
            password_buffer[password_length] = '\0';
            char* encrypted_password = crypt(password_buffer, password_entry->sp_pwdp);
            
            if (std::strcmp(encrypted_password, password_entry->sp_pwdp) != 0) {
                const std::string error_message = "Invalid password";
                std::cerr << "[AUTH] " << error_message << std::endl;
                SSL_write(ssl_connection, error_message.c_str(), error_message.length() + 1);
                return false;
            }
            
            const std::string success_message = "Authentication successful\n";
            std::cout << "[AUTH] User " << username << " authenticated successfully" << std::endl;
            SSL_write(ssl_connection, success_message.c_str(), success_message.length() + 1);
            
            return true;
        }
        
        void SendClientIPAddress(int client_ip) {
            std::string ip_message = std::to_string(client_ip);
            std::cout << "[NETWORK] Assigning virtual IP: " 
                     << Config::VIRTUAL_NETWORK << client_ip << "/24" << std::endl;
            
            SSL_write(ssl_connection, ip_message.c_str(), ip_message.length() + 1);
        }
        
        void StartDataForwarding() {
            std::cout << "[FORWARD] Starting data forwarding between client and TUN device" << std::endl;
            
            char data_buffer[Config::BUFFER_SIZE];
            fd_set read_set;
            
            while (true) {
                FD_ZERO(&read_set);
                FD_SET(client_socket, &read_set);
                FD_SET(tun_device_fd, &read_set);
                
                int select_result = select(FD_SETSIZE, &read_set, nullptr, nullptr, nullptr);
                if (select_result < 0) {
                    std::cerr << "[FORWARD] Select error: " << strerror(errno) << std::endl;
                    break;
                }
                
                // 从TUN设备读取并转发到客户端
                if (FD_ISSET(tun_device_fd, &read_set)) {
                    std::memset(data_buffer, 0, sizeof(data_buffer));
                    int bytes_read = read(tun_device_fd, data_buffer, Config::BUFFER_SIZE);
                    
                    if (bytes_read > 0) {
                        SSL_write(ssl_connection, data_buffer, bytes_read);
                    }
                }
                
                // 从客户端读取并转发到TUN设备
                if (FD_ISSET(client_socket, &read_set)) {
                    std::memset(data_buffer, 0, sizeof(data_buffer));
                    int bytes_read = SSL_read(ssl_connection, data_buffer, Config::BUFFER_SIZE);
                    
                    if (bytes_read == 0) {
                        std::cout << "[FORWARD] SSL connection closed by client" << std::endl;
                        break;
                    } else if (bytes_read > 0) {
                        write(tun_device_fd, data_buffer, bytes_read);
                    }
                }
            }
        }
        
        void Cleanup() {
            if (ssl_connection) {
                SSL_shutdown(ssl_connection);
                SSL_free(ssl_connection);
                ssl_connection = nullptr;
            }
            
            if (tun_device_fd >= 0) {
                close(tun_device_fd);
                tun_device_fd = -1;
            }
            
            if (client_socket >= 0) {
                close(client_socket);
                client_socket = -1;
            }
        }
    };

    // VPN服务器
    class VPNServer {
    private:
        SSLContextManager ssl_manager;
        int listening_socket;
        bool running;
        
    public:
        VPNServer() : listening_socket(-1), running(false) {}
        
        bool Initialize() {
            std::cout << "[SERVER] Initializing VPN server..." << std::endl;
            
            if (!CreateListeningSocket()) {
                return false;
            }
            
            std::cout << "[SERVER] VPN server initialized successfully" << std::endl;
            std::cout << "[SERVER] Listening on port " << Config::SERVER_PORT << std::endl;
            
            return true;
        }
        
        void Start() {
            running = true;
            std::cout << "[SERVER] Server started, waiting for connections..." << std::endl;
            
            while (running) {
                struct sockaddr_in client_address;
                socklen_t address_length = sizeof(client_address);
                
                int client_socket = accept(listening_socket, 
                                         (struct sockaddr*)&client_address, 
                                         &address_length);
                
                if (client_socket < 0) {
                    std::cerr << "[SERVER] Failed to accept client connection: " 
                             << strerror(errno) << std::endl;
                    continue;
                }
                
                std::cout << "[SERVER] New connection from " 
                         << inet_ntoa(client_address.sin_addr) << ":" 
                         << ntohs(client_address.sin_port) << std::endl;
                
                // 在新线程中处理客户端连接
                std::thread([this, client_socket]() {
                    HandleClientConnection(client_socket);
                }).detach();
            }
        }
        
        void Stop() {
            running = false;
            if (listening_socket >= 0) {
                close(listening_socket);
                listening_socket = -1;
            }
            std::cout << "[SERVER] Server stopped" << std::endl;
        }
        
    private:
        bool CreateListeningSocket() {
            listening_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            CHECK_ERROR(listening_socket, "Failed to create socket");
            
            struct sockaddr_in server_address;
            std::memset(&server_address, 0, sizeof(server_address));
            server_address.sin_family = AF_INET;
            server_address.sin_addr.s_addr = INADDR_ANY;
            server_address.sin_port = htons(Config::SERVER_PORT);
            
            int reuse_addr = 1;
            setsockopt(listening_socket, SOL_SOCKET, SO_REUSEADDR, &reuse_addr, sizeof(reuse_addr));
            
            int bind_result = bind(listening_socket, 
                                 (struct sockaddr*)&server_address, 
                                 sizeof(server_address));
            CHECK_ERROR(bind_result, "Failed to bind socket");
            
            int listen_result = listen(listening_socket, 10);
            CHECK_ERROR(listen_result, "Failed to listen on socket");
            
            return true;
        }
        
        void HandleClientConnection(int client_socket) {
            SSL* ssl = SSL_new(ssl_manager.GetContext());
            SSL_set_fd(ssl, client_socket);
            
            int ssl_accept_result = SSL_accept(ssl);
            if (ssl_accept_result <= 0) {
                std::cerr << "[SSL] Failed to establish SSL connection: " << ssl_accept_result << std::endl;
                SSL_free(ssl);
                close(client_socket);
                return;
            }
            
            std::cout << "[SSL] SSL connection established with client" << std::endl;
            std::cout << "[SSL] Using cipher: " << SSL_get_cipher(ssl) << std::endl;
            
            ClientConnectionHandler handler(ssl, client_socket);
            handler.Process();
            
            std::cout << "[SERVER] Client connection closed" << std::endl;
        }
    };
}

int main() {
    std::cout << "=========================================" << std::endl;
    std::cout << "        VPN Server Starting Up          " << std::endl;
    std::cout << "=========================================" << std::endl;
    
    try {
        VPN::VPNServer server;
        
        if (!server.Initialize()) {
            std::cerr << "[MAIN] Failed to initialize VPN server" << std::endl;
            return 1;
        }
        
        server.Start();
        
    } catch (const std::exception& e) {
        std::cerr << "[MAIN] Exception: " << e.what() << std::endl;
        return 1;
    }
    
    return 0;
}
