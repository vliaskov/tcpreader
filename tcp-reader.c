#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <limits.h>
#include <errno.h>
#include <sys/socket.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#define HTTPS_PORT "443"
#define MAX_URL_LEN 2048

// Parse URL: supports https://host[:port][/path]
// output host, port, path (must be freed if allocated)
int parse_url(const char *url, char **host, char **port, char **path) {
    const char *p;
    if (strncmp(url, "https://", 8) != 0) {
        fprintf(stderr, "Only https:// URLs supported\n");
        return -1;
    }
    p = url + 8;
    const char *slash = strchr(p, '/');
    const char *colon = strchr(p, ':');
    
    if (!slash) slash = url + strlen(url);

    if (colon && colon < slash) {
        // host:port format
        size_t hlen = colon - p;
        *host = strndup(p, hlen);
        size_t plen = slash - colon - 1;
        *port = strndup(colon + 1, plen);
    } else {
        // no port
        size_t hlen = slash - p;
        *host = strndup(p, hlen);
        *port = strdup(HTTPS_PORT);
    }
    if (*slash)
        *path = strdup(slash);
    else
        *path = strdup("/");

    return 0;
}

int create_socket(const char *host, const char *port, int tcp_rcvbuf) {
    struct addrinfo hints, *res, *rp;
    int sock = -1;
    int rc;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;    // IPv4 or IPv6
    hints.ai_socktype = SOCK_STREAM;

    if ((rc = getaddrinfo(host, port, &hints, &res)) != 0) {
        fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(rc));
        return -1;
    }

    for (rp = res; rp != NULL; rp = rp->ai_next) {
        sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock == -1) continue;

        // Set TCP receive buffer size
        if (setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &tcp_rcvbuf, sizeof(tcp_rcvbuf)) < 0) {
            perror("setsockopt SO_RCVBUF");
            // Not fatal, continue
        }

        if (connect(sock, rp->ai_addr, rp->ai_addrlen) == 0) {
            break;  // success
        }
        close(sock);
        sock = -1;
    }

    freeaddrinfo(res);
    return sock;
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "Usage: %s <https_url> <tcp_rcvbuf_size> <bytes_to_read>\n", argv[0]);
        return 1;
    }

    const char *url = argv[1];
    int tcp_rcvbuf = atoi(argv[2]);
    int bytes_to_read = atoi(argv[3]);

    if (tcp_rcvbuf <= 0 || bytes_to_read <= 0) {
        fprintf(stderr, "tcp_rcvbuf_size and bytes_to_read must be positive integers\n");
        return 1;
    }

    char *host = NULL, *port = NULL, *path = NULL;
    if (parse_url(url, &host, &port, &path) != 0) {
        fprintf(stderr, "Failed to parse URL\n");
        return 1;
    }

    // Initialize OpenSSL
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        fprintf(stderr, "SSL_CTX_new failed\n");
        goto cleanup_url;
    }

    int sock = create_socket(host, port, tcp_rcvbuf);
    if (sock < 0) {
        fprintf(stderr, "Failed to create and connect socket\n");
        goto cleanup_ssl;
    }

    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        fprintf(stderr, "SSL_new failed\n");
        goto cleanup_sock;
    }

    SSL_set_fd(ssl, sock);

    if (SSL_connect(ssl) != 1) {
        fprintf(stderr, "SSL_connect failed\n");
        ERR_print_errors_fp(stderr);
        goto cleanup_ssl_obj;
    }

    // Compose GET request
    char request[4096];
    snprintf(request, sizeof(request),
             "GET %s HTTP/1.1\r\n"
             "Host: %s\r\n"
             "Connection: close\r\n"
             "User-Agent: my-c-https-client/1.0\r\n"
             "\r\n",
             path, host);

    if (SSL_write(ssl, request, strlen(request)) <= 0) {
        fprintf(stderr, "SSL_write failed\n");
        ERR_print_errors_fp(stderr);
        goto cleanup_ssl_obj;
    }

    // Read bytes_to_read bytes from SSL connection
    char *buf = malloc(bytes_to_read);
    if (!buf) {
        perror("malloc");
        goto cleanup_ssl_obj;
    }

    int total_read = 0;
    while (total_read < bytes_to_read) {
        int to_read = bytes_to_read - total_read;
        int r = SSL_read(ssl, buf + total_read, to_read);
        if (r <= 0) {
            int err = SSL_get_error(ssl, r);
            if (err == SSL_ERROR_ZERO_RETURN) {
                // Connection closed cleanly
                break;
            }
            fprintf(stderr, "SSL_read error or connection closed unexpectedly\n");
            ERR_print_errors_fp(stderr);
            break;
        }
        total_read += r;
    }

    // Print the received bytes to stdout
    fwrite(buf, 1, total_read, stdout);
    fflush(stdout);

    free(buf);

    // Now sleep infinitely with max argument allowed by sleep()
    // sleep() takes unsigned int, max is UINT_MAX (usually 4294967295)
    // Loop indefinitely
    unsigned int max_sleep = UINT_MAX;
    while(1) {
        sleep(max_sleep);
    }

cleanup_ssl_obj:
    SSL_shutdown(ssl);
    SSL_free(ssl);
cleanup_sock:
    close(sock);
cleanup_ssl:
    SSL_CTX_free(ctx);
cleanup_url:
    free(host);
    free(port);
    free(path);
    return 0;
}
