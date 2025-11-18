#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#define BUFFER_SIZE 65536

// 全域變數
static volatile int keep_running = 1;
static unsigned char target_ip_bytes[4];
static FILE *log_file = NULL;

// IP 服務資料庫 (常見的服務)
typedef struct {
    const char *ip_range;
    const char *service;
} IPService;

IPService known_services[] = {
    {"142.250.", "Google (YouTube/Gmail/Maps)"},
    {"172.217.", "Google Services"},
    {"216.58.", "Google Services"},
    {"8.8.8.8", "Google DNS"},
    {"8.8.4.4", "Google DNS"},
    {"157.240.", "Facebook/Instagram"},
    {"31.13.", "Facebook"},
    {"185.60.216.", "TikTok"},
    {"13.224.", "Amazon CloudFront"},
    {"52.84.", "Amazon CloudFront"},
    {"23.", "Akamai CDN"},
    {"104.16.", "Cloudflare"},
    {"13.107.", "Microsoft (Azure)"},
    {"20.190.", "Microsoft (Azure)"},
    {"52.96.", "Microsoft (Office365)"},
    {NULL, NULL}
};

// 根據 IP 猜測服務
const char* guess_service_by_ip(const char *ip) {
    for (int i = 0; known_services[i].ip_range != NULL; i++) {
        if (strncmp(ip, known_services[i].ip_range, strlen(known_services[i].ip_range)) == 0) {
            return known_services[i].service;
        }
    }
    return "Unknown Service";
}

// 執行 nslookup 查詢域名
char* reverse_dns_lookup(const char *ip) {
    static char result[256];
    char cmd[512];
    FILE *fp;
    
    snprintf(cmd, sizeof(cmd), "nslookup %s 2>/dev/null | grep 'name =' | head -1 | awk '{print $NF}'", ip);
    fp = popen(cmd, "r");
    
    if (fp != NULL) {
        if (fgets(result, sizeof(result), fp) != NULL) {
            // 移除換行符
            result[strcspn(result, "\n")] = 0;
            pclose(fp);
            if (strlen(result) > 0 && strcmp(result, "") != 0) {
                return result;
            }
        }
        pclose(fp);
    }
    
    return NULL;
}

// 信號處理
void signal_handler(int signum) {
    if (signum == SIGINT || signum == SIGTERM) {
        printf("\n\n正在停止監聽...\n");
        keep_running = 0;
    }
}

// 取得當前時間字串
void get_timestamp(char *buffer, size_t size) {
    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    strftime(buffer, size, "%Y-%m-%d %H:%M:%S", t);
}

// 檢查是否為目標 IP
int is_target_traffic(unsigned char *ip) {
    return memcmp(ip, target_ip_bytes, 4) == 0;
}

// 分析 TLS SNI (Server Name Indication) - 可以看到域名!
void parse_tls_sni(unsigned char *data, int size, const char *src_ip, const char *dst_ip) {
    // TLS ClientHello 的特徵
    if (size < 43) return;
    
    // 檢查是否為 TLS ClientHello (0x16 0x03 0x01/0x03)
    if (data[0] != 0x16) return;
    if (data[1] != 0x03) return;
    if (data[5] != 0x01) return; // ClientHello
    
    // 搜尋 SNI extension (type 0x0000)
    int pos = 43; // 跳過固定的 header
    
    // 跳過 session ID
    if (pos < size) {
        int session_id_len = data[pos];
        pos += 1 + session_id_len;
    }
    
    // 跳過 cipher suites
    if (pos + 2 < size) {
        int cipher_len = (data[pos] << 8) | data[pos + 1];
        pos += 2 + cipher_len;
    }
    
    // 跳過 compression methods
    if (pos + 1 < size) {
        int comp_len = data[pos];
        pos += 1 + comp_len;
    }
    
    // Extensions
    if (pos + 2 < size) {
        int ext_len = (data[pos] << 8) | data[pos + 1];
        pos += 2;
        
        int ext_end = pos + ext_len;
        
        while (pos + 4 < ext_end && pos + 4 < size) {
            int ext_type = (data[pos] << 8) | data[pos + 1];
            int ext_data_len = (data[pos + 2] << 8) | data[pos + 3];
            pos += 4;
            
            // SNI extension (0x0000)
            if (ext_type == 0x0000 && pos + ext_data_len <= size) {
                // SNI list length
                if (pos + 2 < size) {
                    pos += 2; // skip list length
                    
                    // SNI type (0x00 = hostname)
                    if (pos < size && data[pos] == 0x00) {
                        pos += 1;
                        
                        // Hostname length
                        if (pos + 2 < size) {
                            int hostname_len = (data[pos] << 8) | data[pos + 1];
                            pos += 2;
                            
                            if (pos + hostname_len <= size && hostname_len > 0 && hostname_len < 256) {
                                char hostname[256];
                                memcpy(hostname, data + pos, hostname_len);
                                hostname[hostname_len] = '\0';
                                
                                char timestamp[32];
                                get_timestamp(timestamp, sizeof(timestamp));
                                
                                printf("\n[%s] 🌐 HTTPS 訪問 (SNI)\n", timestamp);
                                printf("  網站: %s\n", hostname);
                                printf("  目的 IP: %s\n", dst_ip);
                                printf("  來源: %s\n", src_ip);
                                printf("----------------------------------------\n");
                                
                                if (log_file) {
                                    fprintf(log_file, "[%s] HTTPS 訪問: %s (IP: %s, 來源: %s)\n",
                                            timestamp, hostname, dst_ip, src_ip);
                                    fflush(log_file);
                                }
                                
                                return;
                            }
                        }
                    }
                }
            }
            
            pos += ext_data_len;
        }
    }
}

// 解析 HTTP 請求
void parse_http_request(unsigned char *data, int size, const char *src_ip, const char *dst_ip) {
    char timestamp[32];
    get_timestamp(timestamp, sizeof(timestamp));
    
    // 檢查是否為 HTTP 請求
    if (size > 4 && (strncmp((char*)data, "GET ", 4) == 0 ||
                     strncmp((char*)data, "POST", 4) == 0 ||
                     strncmp((char*)data, "HEAD", 4) == 0)) {
        
        char *line = strtok((char*)data, "\r\n");
        char method[10] = {0};
        char path[512] = {0};
        char host[256] = {0};
        
        if (line) {
            sscanf(line, "%s %s", method, path);
        }
        
        // 尋找 Host header
        while ((line = strtok(NULL, "\r\n")) != NULL) {
            if (strncasecmp(line, "Host:", 5) == 0) {
                sscanf(line, "Host: %s", host);
                break;
            }
        }
        
        if (strlen(host) > 0) {
            printf("\n[%s] 📄 HTTP 請求\n", timestamp);
            printf("  方法: %s\n", method);
            printf("  完整網址: http://%s%s\n", host, path);
            printf("  來源: %s\n", src_ip);
            printf("  目的: %s\n", dst_ip);
            printf("----------------------------------------\n");
            
            if (log_file) {
                fprintf(log_file, "[%s] HTTP: %s http://%s%s (來源: %s)\n",
                        timestamp, method, host, path, src_ip);
                fflush(log_file);
            }
        }
    }
}

// 解析 DNS 查詢
void parse_dns_query(unsigned char *data, int size, const char *src_ip) {
    if (size < 12) return;
    
    int pos = 12;
    char domain[256] = {0};
    int domain_pos = 0;
    
    while (pos < size && data[pos] != 0) {
        int len = data[pos];
        if (len == 0 || len > 63 || pos + len >= size) break;
        
        if (domain_pos > 0) {
            domain[domain_pos++] = '.';
        }
        
        memcpy(domain + domain_pos, data + pos + 1, len);
        domain_pos += len;
        pos += len + 1;
        
        if (domain_pos >= 255) break;
    }
    
    if (strlen(domain) > 0) {
        char timestamp[32];
        get_timestamp(timestamp, sizeof(timestamp));
        
        printf("\n[%s] 🔍 DNS 查詢\n", timestamp);
        printf("  域名: %s\n", domain);
        printf("  來源: %s\n", src_ip);
        printf("----------------------------------------\n");
        
        if (log_file) {
            fprintf(log_file, "[%s] DNS: %s (來源: %s)\n",
                    timestamp, domain, src_ip);
            fflush(log_file);
        }
    }
}

// 記錄連線並嘗試識別服務
void log_connection(const char *src_ip, const char *dst_ip, int dst_port, const char *protocol) {
    static char last_logged[256] = "";
    char current[256];
    snprintf(current, sizeof(current), "%s:%s:%d", src_ip, dst_ip, dst_port);
    
    // 避免重複記錄
    if (strcmp(last_logged, current) == 0) {
        return;
    }
    strncpy(last_logged, current, sizeof(last_logged));
    
    char timestamp[32];
    get_timestamp(timestamp, sizeof(timestamp));
    
    const char *service = guess_service_by_ip(dst_ip);
    char *reverse_dns = reverse_dns_lookup(dst_ip);
    
    printf("\n[%s] 🔗 %s 連線\n", timestamp, protocol);
    printf("  目的 IP: %s (Port: %d)\n", dst_ip, dst_port);
    printf("  推測服務: %s\n", service);
    
    if (reverse_dns != NULL && strlen(reverse_dns) > 0) {
        printf("  域名: %s\n", reverse_dns);
    }
    
    printf("  來源: %s\n", src_ip);
    printf("----------------------------------------\n");
    
    if (log_file) {
        if (reverse_dns != NULL && strlen(reverse_dns) > 0) {
            fprintf(log_file, "[%s] %s連線: %s (%s) - %s (來源: %s)\n",
                    timestamp, protocol, dst_ip, reverse_dns, service, src_ip);
        } else {
            fprintf(log_file, "[%s] %s連線: %s - %s (來源: %s)\n",
                    timestamp, protocol, dst_ip, service, src_ip);
        }
        fflush(log_file);
    }
}

// 處理封包
void process_packet(unsigned char *buffer, int size) {
    struct iphdr *iph = (struct iphdr *)(buffer + sizeof(struct ethhdr));
    unsigned int iphdr_len = iph->ihl * 4;
    
    if (size < sizeof(struct ethhdr) + iphdr_len) return;
    
    char src_ip[16], dst_ip[16];
    inet_ntop(AF_INET, &(iph->saddr), src_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &(iph->daddr), dst_ip, INET_ADDRSTRLEN);
    
    unsigned char *src_ip_bytes = (unsigned char *)&(iph->saddr);
    unsigned char *dst_ip_bytes = (unsigned char *)&(iph->daddr);
    
    if (!is_target_traffic(src_ip_bytes) && !is_target_traffic(dst_ip_bytes)) {
        return;
    }
    
    // TCP 流量
    if (iph->protocol == IPPROTO_TCP) {
        struct tcphdr *tcph = (struct tcphdr *)(buffer + sizeof(struct ethhdr) + iphdr_len);
        unsigned int tcphdr_len = tcph->doff * 4;
        unsigned short src_port = ntohs(tcph->source);
        unsigned short dst_port = ntohs(tcph->dest);
        
        unsigned char *payload = buffer + sizeof(struct ethhdr) + iphdr_len + tcphdr_len;
        int payload_size = size - (sizeof(struct ethhdr) + iphdr_len + tcphdr_len);
        
        if (payload_size > 0) {
            // HTTP (port 80)
            if (dst_port == 80 || src_port == 80) {
                parse_http_request(payload, payload_size, src_ip, dst_ip);
            }
            // HTTPS (port 443) - 嘗試提取 SNI
            else if (dst_port == 443 && is_target_traffic(src_ip_bytes)) {
                parse_tls_sni(payload, payload_size, src_ip, dst_ip);
            }
        }
        
        // 記錄新的 HTTPS 連線
        if (dst_port == 443 && tcph->syn && !tcph->ack && is_target_traffic(src_ip_bytes)) {
            log_connection(src_ip, dst_ip, dst_port, "HTTPS");
        }
    }
    // UDP 流量
    else if (iph->protocol == IPPROTO_UDP) {
        struct udphdr *udph = (struct udphdr *)(buffer + sizeof(struct ethhdr) + iphdr_len);
        unsigned short src_port = ntohs(udph->source);
        unsigned short dst_port = ntohs(udph->dest);
        
        unsigned char *payload = buffer + sizeof(struct ethhdr) + iphdr_len + sizeof(struct udphdr);
        int payload_size = size - (sizeof(struct ethhdr) + iphdr_len + sizeof(struct udphdr));
        
        // DNS (port 53)
        if ((dst_port == 53 || src_port == 53) && payload_size > 0 && is_target_traffic(src_ip_bytes)) {
            parse_dns_query(payload, payload_size, src_ip);
        }
    }
}

int main(int argc, char *argv[]) {
    if (argc != 3) {
        printf("使用方法: %s <interface> <target_ip>\n", argv[0]);
        printf("範例: %s enp0s3 192.168.0.156\n", argv[0]);
        return 1;
    }
    
    const char *interface = argv[1];
    const char *target_ip = argv[2];
    
    if (geteuid() != 0) {
        fprintf(stderr, "錯誤: 需要 root 權限\n");
        return 1;
    }
    
    inet_pton(AF_INET, target_ip, target_ip_bytes);
    
    char log_filename[64];
    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    snprintf(log_filename, sizeof(log_filename), "traffic_%04d%02d%02d_%02d%02d%02d.log",
             t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
             t->tm_hour, t->tm_min, t->tm_sec);
    
    log_file = fopen(log_filename, "w");
    
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    printf("=== 增強型網路流量監聽器 ===\n");
    printf("網路介面: %s\n", interface);
    printf("目標 IP: %s\n", target_ip);
    printf("日誌檔案: %s\n", log_filename);
    printf("\n功能:\n");
    printf("  🔍 DNS 查詢偵測\n");
    printf("  🌐 HTTPS SNI 提取 (可看到域名!)\n");
    printf("  📄 HTTP 完整 URL\n");
    printf("  🔗 自動識別服務 (YouTube, Facebook 等)\n");
    printf("  🌍 反向 DNS 查詢\n");
    printf("\n開始監聽...\n");
    printf("========================================\n");
    
    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) {
        perror("socket");
        return 1;
    }
    
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, interface, IFNAMSIZ - 1);
    
    if (ioctl(sock, SIOCGIFINDEX, &ifr) < 0) {
        perror("ioctl");
        close(sock);
        return 1;
    }
    
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = ifr.ifr_ifindex;
    sll.sll_protocol = htons(ETH_P_ALL);
    
    if (bind(sock, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        perror("bind");
        close(sock);
        return 1;
    }
    
    unsigned char buffer[BUFFER_SIZE];
    int packet_count = 0;
    int target_packet_count = 0;
    
    while (keep_running) {
        int data_size = recvfrom(sock, buffer, BUFFER_SIZE, 0, NULL, NULL);
        
        if (data_size < 0) {
            if (keep_running) {
                perror("recvfrom");
            }
            break;
        }
        
        if (data_size > sizeof(struct ethhdr) + sizeof(struct iphdr)) {
            struct iphdr *iph = (struct iphdr *)(buffer + sizeof(struct ethhdr));
            unsigned char *src_ip_bytes = (unsigned char *)&(iph->saddr);
            unsigned char *dst_ip_bytes = (unsigned char *)&(iph->daddr);
            
            if (is_target_traffic(src_ip_bytes) || is_target_traffic(dst_ip_bytes)) {
                target_packet_count++;
            }
        }
        
        process_packet(buffer, data_size);
        packet_count++;
        
        if (packet_count % 100 == 0) {
            printf("\r已處理 %d 個封包 (目標流量: %d)...", packet_count, target_packet_count);
            fflush(stdout);
        }
    }
    
    printf("\n\n總共處理了 %d 個封包\n", packet_count);
    printf("目標流量封包: %d\n", target_packet_count);
    printf("日誌已儲存到: %s\n", log_filename);
    
    close(sock);
    if (log_file) {
        fclose(log_file);
    }
    
    return 0;
}
