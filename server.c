#include <sys/socket.h>
#include <stdio.h>
#include <string.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <unistd.h>


int main() {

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
    socklen_t addrlen = sizeof(client_addr);

    // process blocks, and kernel waits for client
    // on connection it removes one connection from the queue,
    // creates a new socket and returns a new file descriptor
    client_socket = accept(server_fd, (struct sockaddr *)&client_addr, &addrlen);
    if (client_socket < 0) {
        perror("accept failed");
        exit(EXIT_FAILURE);
    }

    // making a read buffer with padding initialization
    char buffer[4096];
    memset(buffer, 0, sizeof(buffer));

    // reading from the socket
    // subtract 1 to ensure null termination to treat as a string
    ssize_t bytes_read = read(client_socket, buffer, sizeof(buffer)-1);
    if (bytes_read < 0) {
        perror("read failed");
        close(client_socket);
        close(server_fd);
        exit(EXIT_FAILURE);
    }
    printf("Received rqeuest:\n%s\n", buffer);

    // reading the buffer
    char *headers_end = strstr(buffer, "\r\n\r\n");
    if (headers_end == NULL) {
        printf("Incomplete HTTP headers\n");
    }

    char *line_end = strstr(buffer, "\r\n");
    if (line_end == NULL){
        printf("Malformed HTTP request\n");
        close(client_socket);
        close(server_fd);
        return 1;
    } 
    *line_end = '\0';
    char *method = strtok(buffer, " ");
    char *path = strtok(NULL, " ");
    char *version = strtok(NULL, " ");

    if (!method || !path || !version) {
        printf("Invalid HTTP request line\n");
        close(client_socket);
        close(server_fd);
        return 1;
    }
    
    printf("Method: %s\n", method);
    printf("Path: %s\n", path);
    printf("Version: %s\n", version);

    char *headers = line_end + 2;
    char *line = headers;
    int host_found = 0;

    while (line < headers_end) {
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
        line = next+2;
    }
    if (strcmp(version, "HTTP/1.1") == 0 && !host_found){
        printf("HTTP/1.1 request missing Host header\n");
    }

    // Method Acceptance Logic
    // Reject methods other than GET with 405
    if (strcmp(method, "GET") != 0) {
        const char *response = 
            "HTTP/1.1 405 Method Not Allowed\r\n"
            "Content-Length: 18\r\n"
            "Content-Type: text/plain\r\n"
            "Connection: close\r\n"
            "\r\n"
            "Method Not Allowed";            ;
    
            write(client_socket, response, strlen(response));
            close(client_socket);
            close(server_fd);
            return 0;
    }

    // Routing Logic
    if(strcmp(path, "/") == 0){
        const char *body = "Hello from root";
        char response[256];
        
        snprintf(response, sizeof(response),
        "HTTP/1.1 200 OK\r\n"
        "Content-Length: %zu\r\n"
        "Content-Type: text/plain\r\n"
        "Connection: close\r\n"
        "\r\n"
        "%s",
        strlen(body), body);

        write(client_socket, response, strlen(response));
    } else if(strcmp(path, "/test") == 0){
        const char *body = "Hello from test";
        char response[256];
        
        snprintf(response, sizeof(response),
        "HTTP/1.1 200 OK\r\n"
        "Content-Length: %zu\r\n"
        "Content-Type: text/plain\r\n"
        "Connection: close\r\n"
        "\r\n"
        "%s",
        strlen(body), body);

        write(client_socket, response, strlen(response));
    } else {
        const char *body = "Not Found";
        char response[256];

        snprintf(response, sizeof(response),
        "HTTP/1.1 404 Not Found\r\n"
        "Content-Length: %zu\r\n"
        "Content-Type: text/plain\r\n"
        "Connection: close\r\n"
        "\r\n"
        "%s",
        strlen(body), body);

        write(client_socket, response, strlen(response));
    }


    // // HTTP 1.1 response
    // const char *response = 
    //     "HTTP/1.1 200 OK\r\n"
    //     "Content-Length: %zu\r\n"
    //     "Content-Type: text/plain\r\n"
    //     "Connection: close\r\n"
    //     "\r\n"
    //     "Hello, world!";

    // // write to the socket
    // ssize_t bytes_sent = write(client_socket, response, strlen(response));
    // if (bytes_sent < 0) {
    //     perror("write failed");
    //     exit(EXIT_FAILURE);
    // }

    // release kernel socket objects, frees file
    // descriptors and sends TCP FIN packets
    close(client_socket);
    close(server_fd);

    return 0;
}

