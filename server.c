#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include <sys/socket.h>
#include <sys/stat.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <errno.h>
#include <sys/wait.h>
#include <arpa/inet.h>

#define DOCROOT "./www"



// helper function for writing bytes
ssize_t write_all(int fd, const void *buf, size_t count){
    size_t total = 0;
    const char *p = buf;
    while (total < count){
        ssize_t n = write(fd, p+total, count-total);
        if(n<=0){
            return -1;
        }
        total += n;
    }
    return total;
}

// access log function
void log_access(const char *client_ip, 
const char *method,
const char *path,
const char *version,
int status,
off_t bytes){
    fprintf(stdout, 
    "%s \"%s %s %s\" %d %ld\n",
    client_ip, method, path, version, status, (long)bytes);
    fflush(stdout);    
}

// helper function for sending error response
void send_err(int client_fd, int status_code, 
    const char *status_text, int keep_alive, const char *resp_version){
        char response[256];
        const char *conn_hdr = keep_alive ? "keep-alive" : "close";
        snprintf(response, sizeof(response),
        "%s %d %s\r\n"
        "Content-Length: %zu\r\n"
        "Content-Type: text/plain\r\n"
        "Connection: %s\r\n"
        "\r\n"
        "%s", resp_version,
        status_code, status_text, strlen(status_text), conn_hdr, status_text);
        write_all(client_fd, response, strlen(response));

    }

// helper function for sending file
void send_file(int client_fd, const char *filepath, off_t filesize, const char *mime,
int head_only, int keep_alive, const char *resp_version){

    int fd = open(filepath, O_RDONLY);
    if (fd < 0) {
        send_err(client_fd, 403, "Forbidden", 1, resp_version);
        return;
    }
    char headers[256];
    const char *conn_hdr = keep_alive ? "keep-alive" : "close";
    snprintf(headers, sizeof(headers),
    "%s 200 OK\r\n"
    "Content-Length: %zu\r\n"
    "Content-Type: %s\r\n"
    "Connection: %s\r\n"
    "\r\n", resp_version, filesize, mime, conn_hdr
    );

    if (write_all(client_fd, headers, strlen(headers)) < 0) {
        close(fd);
        close(client_fd);
        return;
    }
    
    if(!head_only){
        char buff[4096];
        ssize_t n;
        while ((n = read(fd, buff, sizeof(buff)))> 0) {
            if (write_all(client_fd, buff, n) < 0){
                break;
            }
        }
        if (n<0){
                perror("read file");
            }
    }
    close(fd);
}

// mime detection function
const char *get_mime_type(const char *path){
    const char *ext = strrchr(path, '.');
    if (!ext) return "application/octet-stream";

    if (strcmp(ext, ".html") == 0) return "text/html";
    if (strcmp(ext, ".htm")  == 0) return "text/html";
    if (strcmp(ext, ".css")  == 0) return "text/css";
    if (strcmp(ext, ".js")   == 0) return "application/javascript";
    if (strcmp(ext, ".json") == 0) return "application/json";
    if (strcmp(ext, ".png")  == 0) return "image/png";
    if (strcmp(ext, ".jpg")  == 0) return "image/jpeg";
    if (strcmp(ext, ".jpeg") == 0) return "image/jpeg";
    if (strcmp(ext, ".gif")  == 0) return "image/gif";
    if (strcmp(ext, ".svg")  == 0) return "image/svg+xml";
    if (strcmp(ext, ".txt")  == 0) return "text/plain";

    return "application/octet-stream";
}

// function for handling socket request
void handle_connection(int client_fd, const char *client_ip ) {

    // struct for checking file stats
    struct stat st;

    // making a read buffer with padding initialization
        char buffer[8192];
        size_t buf_len = 0;
        memset(buffer, 0, sizeof(buffer));

        // default response version
        const char *resp_version = "HTTP/1.1";

        // reading from the socket
        // subtract 1 to ensure null termination to treat as a string
        while (1) {

            // default keep-alive for HTTP/1.1
            int keep_alive = 1;

            ssize_t bytes_read = read(client_fd, buffer+buf_len, sizeof(buffer)-buf_len);
            if (bytes_read == 0) {
                close(client_fd);
                return;
            } else if (bytes_read < 0) {
                if (errno == EINTR) continue;
                perror("read failed");
                close(client_fd);
                return;
            }
            buf_len += bytes_read;

            // reading the buffer
            // reading headers
            char *headers_end_req;
            while ((headers_end_req = memmem(buffer, buf_len, "\r\n\r\n", 4))){

                size_t req_len = headers_end_req + 4 - buffer;

                char request[4096];
                if (req_len>=sizeof(request)){
                    send_err(client_fd, 413, "Request Too Large", 0, resp_version);
                    return;
                }
                memcpy(request, buffer, req_len);
                request[req_len] = '\0';

                char *line_end = strstr(request, "\r\n");
                if (line_end == NULL){
                    send_err(client_fd, 400, "Bad Request", 0, resp_version);
                    return;
                } 
                *line_end = '\0'; 
                char *sp1 = strchr(request, ' ');
                if (!sp1) {
                    send_err(client_fd, 400, "Bad Request", 0, resp_version);
                    return;
                }
                *sp1 = '\0';
                char *method = request;
                char *sp2 = strchr(sp1+1, ' ');
                if(!sp2){
                    send_err(client_fd, 400, "Bad Request", 0, resp_version);
                    return;
                }
                *sp2 = '\0';
                char *path = sp1+1;
                char *version = sp2+1;


                if (!method || !path || !version) {
                    printf("Invalid HTTP request line\n");
                    close(client_fd);
                    return;
                }
                
                printf("Method: %s\n", method);
                printf("Path: %s\n", path);
                printf("Version: %s\n", version);

                char *headers = line_end + 2;
                char *line = headers;
                int host_found = 0;

                while (line < headers_end_req) {
                    char *next = strstr(line, "\r\n");
                    if (!next) break;

                    *next = '\0';
                    if (*line == '\0') {
                        break;
                    }

                    printf("Headers: %s\n", line);
                    if (strncasecmp(line, "Host:", 5) == 0){
                        host_found = 1;
                    }

                    if (strncasecmp(line, "Connection:", 11) == 0){
                        if (strstr(line, "close")){
                            keep_alive = 0;
                        } else if (strstr(line, "keep-alive")){
                            keep_alive = 1;
                        }
                    }
                    line = next+2;
                }

                // default response version
                const char *resp_version = "HTTP/1.1";

                // checking http version
            if (strcmp(version, "HTTP/1.1") == 0 && !host_found){
                send_err(client_fd, 400, "Bad Request", 0, resp_version);
                return;
            }

            if (strcmp(version, "HTTP/1.0")==0){
                keep_alive = 0;
            }

            // Method Acceptance Logic
            int is_head = 0;
            // Reject methods other than GET with 405
            if (strcmp(method, "GET") == 0) {
                is_head = 0;
            } else if(strcmp(method, "HEAD") == 0){
                is_head = 1;
            }else {
                send_err(client_fd, 405, "Method Not Allowed", keep_alive, resp_version);
                log_access(client_ip, method, path, version, 405, 0);
                return;
            }

            // Routing Logic
            // reject malicious directory traversal
            if (strstr(path, "..") != NULL){
                send_err(client_fd, 403, "Forbidden", keep_alive, resp_version);
                log_access(client_ip, method, path, version, 403, 0);
                return;
            }  

            // serve index.html for root
            if (strcmp(path, "/") == 0){
                path = "/index.html";
            } 

            // build filepath
            char filepath[512];
            snprintf(filepath, sizeof(filepath), "%s%s", DOCROOT, path);

            // check file existence
            if (stat(filepath, &st) < 0){
                    send_err(client_fd, 404, "Not Found", keep_alive, resp_version);
                    log_access(client_ip, method, path, version, 404, 0);
                    return;
            } 

            // check file acceptability
            if(!S_ISREG(st.st_mode)) {
                    send_err(client_fd, 403, "Forbidden", keep_alive, resp_version);
                    log_access(client_ip, method, path, version, 403, 0);
                    return;
            } 

            // serve file logic
            const char *mime = get_mime_type(filepath);
            off_t logged_bytes = is_head ? 0 : st.st_size;
            log_access(client_ip, method, path, version, 200, logged_bytes);
            send_file(client_fd, filepath, st.st_size, mime, is_head, keep_alive, "HTTP/1.1");
            
            memmove(buffer, buffer+req_len, buf_len - req_len);
            buf_len -= req_len;

            if (!keep_alive){
                close(client_fd);
                return;
            }

            }

        }
        close(client_fd);
    }

// reap children
void reap_children(int signo){
    (void)signo;

    while (waitpid(-1, NULL, WNOHANG)>0){
        // reap dead children
    }
}

int main() {

    // handle SIGPIPE
    signal(SIGPIPE, SIG_IGN);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = reap_children;
    sa.sa_flags = SA_RESTART;
    sigemptyset(&sa.sa_mask);


    if(sigaction(SIGCHLD, &sa, NULL) < 0){
        perror("sigaction");
        exit(EXIT_FAILURE);
    }

    // sockaddr_in describes IPv4 socket address - 
    // address family, port, IP address, padding
    struct sockaddr_in server_addr; 
    // without memset there would be uninitialized 
    // padding in entire struct, leading to undefined behaviour
    memset(&server_addr, 0, sizeof(server_addr));

    // AF_INET -> IPv4, SOCK_STREAM -> byte stream, 0 -> 
    // kernel chooses protocol
    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd == -1) {
        perror("socket creation failed");
        exit(EXIT_FAILURE);
    }
    int opt = 1;
    if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt))<0){
        perror("setsockopt failed");
        exit(EXIT_FAILURE);
    }

    // configure server address family
    server_addr.sin_family = AF_INET;
    // Htons -> network byte order is big-enidian, x86 is   
    // little-enidian, htons converts host -> network order,
    // otherwise breaks portability
    server_addr.sin_port = htons(8080);
    // bind to all available network interface - localhost,
    // ethernet, wifi
    server_addr.sin_addr.s_addr = INADDR_ANY;

    // reserves socket with IP 0.0.0.0 and port 8080 to bind
    if(bind(server_fd, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        perror("bind failed");
        exit(EXIT_FAILURE);
    }

    // creating a connection queue to complete TCP handshakes
    // and queue incoming connections
    if (listen(server_fd, SOMAXCONN) < 0){
        perror("listen failed");
        exit(EXIT_FAILURE);
    }

    // store client IP and port
    int client_socket;
    struct sockaddr_in client_addr;
    memset(&client_addr, 0, sizeof(client_addr));

    while (1) {
        // process blocks, and kernel waits for client
        // on connection it removes one connection from the queue,
        // creates a new socket and returns a new file descriptor
        socklen_t addrlen = sizeof(client_addr);
        client_socket = accept(server_fd, (struct sockaddr *)&client_addr, &addrlen);
        if (client_socket < 0) {
            perror("accept failed");
            continue;
        }

        char client_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &client_addr.sin_addr, client_ip, sizeof(client_ip));

        pid_t pid = fork();
        if (pid<0){
            perror("fork failed");
            close(client_socket);
            continue;
        }

        if (pid == 0){
            // child
            close(server_fd);
            handle_connection(client_socket, client_ip);
            exit(0);
        } else {
            // parent
            close(client_socket);
        }

    }
        
    // release kernel socket objects, frees file
    // descriptors and sends TCP FIN packets
    close(server_fd);

    return 0;
}

