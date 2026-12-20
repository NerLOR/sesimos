/**
 * sesimos - secure, simple, modern web server
 * @brief WebSocket frame handler
 * @file src/worker/ws_frame_handler.c
 * @author Lorenz Stechauner
 * @date 2022-12-30
 */

#include "../defs.h"
#include "func.h"
#include "../logger.h"
#include "../lib/websocket.h"
#include "../workers.h"
#include "../lib/utils.h"

#include <errno.h>
#include <semaphore.h>
#include <string.h>

volatile int ws_sem_init = 0;
static sem_t sem_close_lock;

static int ws_frame_handler(ws_ctx_t *ctx);

void ws_frame_handler_func(ws_ctx_t *ctx) {
    logger_set_prefix("[%*s]%s", ADDRSTRLEN, ctx->client->socket.s_addr, ctx->client->log_prefix);

    if (ws_frame_handler(ctx) == 0) {
        if (ctx->client->ws_close == 3) {
            ws_close(ctx);
        } else {
            ws_handle_frame(ctx);
        }
    } else {
        ws_close(ctx);
    }
}

int ws_handle_connection(client_ctx_t *ctx) {
    info("Upgrading to WebSocket connection");

    if (!ws_sem_init) {
        ws_sem_init = 1;
        sem_init(&sem_close_lock, 0, 1);
    }

    // copy proxy connection details
    proxy_ctx_t *proxy = malloc(sizeof(*proxy));
    memcpy(proxy, ctx->proxy, sizeof(*proxy));

    // free proxy connection slot
    ctx->proxy->initialized = 0;
    proxy_unlock_ctx(ctx->proxy);
    ctx->proxy = proxy;

    sock_set_timeout(&ctx->socket, WS_TIMEOUT);
    sock_set_timeout(&proxy->proxy, WS_TIMEOUT);

    ws_ctx_t *a = malloc(sizeof(ws_ctx_t));
    ws_ctx_t *b = malloc(sizeof(ws_ctx_t));

    a->other  = b,            b->other  = a;
    a->client = ctx,          b->client = ctx;
    a->socket = &ctx->socket, b->socket = &proxy->proxy;

    ws_handle_frame(a);
    ws_handle_frame(b);

    return 0;
}

static int ws_frame_handler(ws_ctx_t *ctx) {
    if (!ctx->other)
        return 1;

    ws_frame frame;
    char buf[CHUNK_SIZE];

    logger_set_prefix("[%s%*s%s]%s", BLD_STR, ADDRSTRLEN, ctx->client->req_host, CLR_STR, ctx->client->log_prefix);

    sock *socket = ctx->socket;
    sock *other = (ctx->socket == &ctx->client->socket) ? &ctx->client->proxy->proxy : &ctx->client->socket;

    if (ws_recv_frame_header(socket, &frame) != 0)
        return -1;

    debug("WebSocket: Peer %s, Opcode=0x%X, Len=%li", (ctx->socket == &ctx->client->socket) ? "client" : "server", frame.opcode, frame.len);

    if (frame.opcode == 0x8) {
        ctx->client->ws_close |= (ctx->socket == &ctx->client->socket) ? 1 : 2;
    }

    if (ws_send_frame_header(other, &frame) != 0)
        return -1;

    if (frame.len > 0) {
        long ret = sock_splice(other, socket, buf, sizeof(buf), frame.len);
        if (ret < 0) {
            error("Unable to forward data in WebSocket");
            return -1;
        } else if (ret != frame.len) {
            error("Unable to forward correct number of bytes in WebSocket");
            return -1;
        }
    }

    return 0;
}

void ws_close(ws_ctx_t *ctx) {
    int other_alive = 0;
    while (sem_wait(&sem_close_lock) != 0) {
        if (errno == EINTR) {
            errno = 0;
            continue;
        } else {
            critical("Unable to lock semaphore");
            return;
        }
    }
    if (ctx->other) {
        other_alive = 1;
        ((ws_ctx_t *)ctx->other)->other = NULL;
    }
    sem_post(&sem_close_lock);

    if (other_alive) {
        proxy_ctx_t *proxy = ctx->client->proxy;
        logger_set_prefix("[%*s]%s", ADDRSTRLEN, ctx->client->socket.s_addr, ctx->client->log_prefix);

        proxy->cnx_e = clock_micros();
        char buf[32];
        info("Closing WebSocket connection (%s)", format_duration(proxy->cnx_e - proxy->cnx_s, buf));

        sock_close(&proxy->proxy);
        free(ctx->client->proxy);
        tcp_pre_close(ctx->client);
    } else {
        tcp_close(ctx->client);
    }
    free(ctx);
    errno = 0;
}
