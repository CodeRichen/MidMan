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
        char path[256] = {0};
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
            printf("\n[%s] HTTP 請求\n", timestamp);
            printf("  方法: %s\n", method);
            printf("  網站: http://%s%s\n", host, path);
            printf("  來源: %s\n", src_ip);
            printf("  目的: %s\n", dst_ip);
            printf("----------------------------------------\n");
            
            // 寫入日誌
            if (log_file) {
                fprintf(log_file, "[%s] %s http://%s%s (來源: %s)\n",
                        timestamp, method, host, path, src_ip);
                fflush(log_file);
            }
        }
    }
}

// 解析 DNS 查詢
void parse_dns_query(unsigned char *data, int size, const char *src_ip) {
    if (size < 12) return;  // DNS header 最少 12 bytes
    
    // 跳過 DNS header (12 bytes)
    int pos = 12;
    char domain[256] = {0};
    int domain_pos = 0;
    
    // 解析域名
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
        
        printf("\n[%s] DNS 查詢\n", timestamp);
        printf("  域名: %s\n", domain);
        printf("  來源: %s\n", src_ip);
        printf("----------------------------------------\n");
        
        // 寫入日誌
        if (log_file) {
            fprintf(log_file, "[%s] DNS 查詢: %s (來源: %s)\n",
                    timestamp, domain, src_ip);
            fflush(log_file);
        }
    }
}

// 處理封包
void process_packet(unsigned char *buffer, int size) {
    struct iphdr *iph = (struct iphdr *)(buffer + sizeof(struct ethhdr));
    unsigned int iphdr_len = iph->ihl * 4;
    
    char src_ip[16], dst_ip[16];
    inet_ntop(AF_INET, &(iph->saddr), src_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &(iph->daddr), dst_ip, INET_ADDRSTRLEN);
    
    unsigned char *src_ip_bytes = (unsigned char *)&(iph->saddr);
    unsigned char *dst_ip_bytes = (unsigned char *)&(iph->daddr);
    
    // 只處理目標裝置的流量
    if (!is_target_traffic(src_ip_bytes) && !is_target_traffic(dst_ip_bytes)) {
        return;
    }
    
    // TCP 流量
    if (iph->protocol == IPPROTO_TCP) {
        struct tcphdr *tcph = (struct tcphdr *)(buffer + sizeof(struct ethhdr) + iphdr_len);
        unsigned int tcphdr_len = tcph->doff * 4;
        unsigned short src_port = ntohs(tcph->source);
        unsigned short dst_port = ntohs(tcph->dest);
        
        // HTTP (port 80)
        if (dst_port == 80 || src_port == 80) {
            unsigned char *payload = buffer + sizeof(struct ethhdr) + iphdr_len + tcphdr_len;
            int payload_size = size - (sizeof(struct ethhdr) + iphdr_len + tcphdr_len);
            
            if (payload_size > 0) {
                parse_http_request(payload, payload_size, src_ip, dst_ip);
            }
        }
        // HTTPS (port 443) - 只記錄連線
        else if (dst_port == 443 && tcph->syn && !tcph->ack) {
            char timestamp[32];
            get_timestamp(timestamp, sizeof(timestamp));
            
            printf("\n[%s] HTTPS 連線\n", timestamp);
            printf("  目的 IP: %s\n", dst_ip);
            printf("  來源: %s\n", src_ip);
            printf("  (HTTPS 流量已加密,無法查看內容)\n");
            printf("----------------------------------------\n");
            
            if (log_file) {
                fprintf(log_file, "[%s] HTTPS 連線到 %s (來源: %s)\n",
                        timestamp, dst_ip, src_ip);
                fflush(log_file);
            }
        }
    }
    // UDP 流量
    else if (iph->protocol == IPPROTO_UDP) {
        struct udphdr *udph = (struct udphdr *)(buffer + sizeof(struct ethhdr) + iphdr_len);
        unsigned short src_port = ntohs(udph->source);
        unsigned short dst_port = ntohs(udph->dest);
        
        // DNS (port 53)
        if (dst_port == 53 || src_port == 53) {
            unsigned char *payload = buffer + sizeof(struct ethhdr) + iphdr_len + sizeof(struct udphdr);
            int payload_size = size - (sizeof(struct ethhdr) + iphdr_len + sizeof(struct udphdr));
            
            if (payload_size > 0 && is_target_traffic(src_ip_bytes)) {
                parse_dns_query(payload, payload_size, src_ip);
            }
        }
    }
}

int main(int argc, char *argv[]) {
    if (argc != 3) {
        printf("使用方法: %s <interface> <target_ip>\n", argv[0]);
        printf("範例: %s enp0s3 192.168.0.156\n", argv[0]);
        printf("\n說明:\n");
        printf("  interface - 網路介面名稱\n");
        printf("  target_ip - 要監聽的目標 IP 地址\n");
        printf("\n注意: 需要 root 權限,且需要先執行 ARP 欺騙\n");
        return 1;
    }
    
    const char *interface = argv[1];
    const char *target_ip = argv[2];
    
    // 檢查 root 權限
    if (geteuid() != 0) {
        fprintf(stderr, "錯誤: 此程式需要 root 權限執行\n");
        return 1;
    }
    
    // 轉換目標 IP
    inet_pton(AF_INET, target_ip, target_ip_bytes);
    
    // 開啟日誌檔案
    char log_filename[64];
    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    snprintf(log_filename, sizeof(log_filename), "traffic_%04d%02d%02d_%02d%02d%02d.log",
             t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
             t->tm_hour, t->tm_min, t->tm_sec);
    
    log_file = fopen(log_filename, "w");
    if (log_file == NULL) {
        perror("無法建立日誌檔案");
    }
    
    // 設定信號處理
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    printf("=== 網路流量監聽器 ===\n");
    printf("網路介面: %s\n", interface);
    printf("目標 IP: %s\n", target_ip);
    printf("日誌檔案: %s\n", log_filename);
    
    // 檢查 IP 轉發
    FILE *fp = fopen("/proc/sys/net/ipv4/ip_forward", "r");
    int ip_forward = 0;
    if (fp) {
        fscanf(fp, "%d", &ip_forward);
        fclose(fp);
    }
    
    printf("\n⚠️  重要檢查:\n");
    printf("   IP 轉發狀態: %s\n", ip_forward ? "✓ 已啟用" : "✗ 未啟用");
    
    if (!ip_forward) {
        printf("\n   ❌ 警告: IP 轉發未啟用!\n");
        printf("   這意味著流量可能不會經過這台電腦。\n");
        printf("   請確保:\n");
        printf("   1. 已在另一個終端執行 ARP 欺騙程式\n");
        printf("   2. 選擇了「監聽模式」(選項 2)\n");
        printf("\n   如需啟用 IP 轉發,執行:\n");
        printf("   sudo sysctl -w net.ipv4.ip_forward=1\n\n");
    } else {
        printf("   ✓ IP 轉發已啟用,可以捕獲流量\n\n");
    }
    
    printf("開始監聽... (按 Ctrl+C 停止)\n");
    printf("========================================\n");
    
    // 建立 raw socket
    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) {
        perror("socket");
        return 1;
    }
    
    // 綁定到指定介面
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
    
    // 開始捕獲封包
    unsigned char buffer[BUFFER_SIZE];
    int packet_count = 0;
    int target_packet_count = 0;
    time_t last_activity = time(NULL);
    
    while (keep_running) {
        int data_size = recvfrom(sock, buffer, BUFFER_SIZE, 0, NULL, NULL);
        
        if (data_size < 0) {
            if (keep_running) {
                perror("recvfrom");
            }
            break;
        }
        
        // 檢查是否為目標流量
        struct iphdr *iph = (struct iphdr *)(buffer + sizeof(struct ethhdr));
        if (data_size > sizeof(struct ethhdr) + sizeof(struct iphdr)) {
            unsigned char *src_ip_bytes = (unsigned char *)&(iph->saddr);
            unsigned char *dst_ip_bytes = (unsigned char *)&(iph->daddr);
            
            if (is_target_traffic(src_ip_bytes) || is_target_traffic(dst_ip_bytes)) {
                target_packet_count++;
                last_activity = time(NULL);
            }
        }
        
        process_packet(buffer, data_size);
        packet_count++;
        
        if (packet_count % 100 == 0) {
            printf("\r已處理 %d 個封包 (目標流量: %d)...", packet_count, target_packet_count);
            fflush(stdout);
        }
        
        // 每 10 秒檢查一次
        static time_t last_check = 0;
        time_t now = time(NULL);
        if (now - last_check >= 10) {
            last_check = now;
            if (target_packet_count == 0) {
                printf("\n⚠️  警告: 尚未捕獲到目標流量,請檢查 ARP 欺騙是否運行\n");
            }
        }
    }
    
    printf("\n\n總共處理了 %d 個封包\n", packet_count);
    printf("目標流量封包: %d\n", target_packet_count);
    
    if (target_packet_count == 0) {
        printf("\n⚠️  未捕獲到任何目標流量!\n");
        printf("可能的原因:\n");
        printf("  1. ARP 欺騙未執行或未成功\n");
        printf("  2. 目標裝置未連線或未產生流量\n");
        printf("  3. IP 轉發未啟用\n");
    }
    
    printf("日誌已儲存到: %s\n", log_filename);
    
    close(sock);
    if (log_file) {
        fclose(log_file);
    }
    
    return 0;
}
