
#include "utils.h"
#include "bouncer.h"
#include "config.h"

#include <errno.h>
#include <semaphore.h>
#include <string.h>

#include "../logger.h"


static const unsigned char IP4_BLOCKS[256] = {
     0 , 'P', 'E', 'N', 'n', 'E', 'D', 'D', 'n', 'n',  0 , 'D', 'n', 'n', 'P', 'n',
    'n', 'n', 'n', 'n', 'n', 'D', 'D', 'N', 'N', 'E', 'D', 'P', 'D', 'D', 'D', 'E',
    'N', 'D', 'n', 'n', 'P', 'E', 'n', 'P', 'N', 'A', 'P', 'p', 'n', 'n', 'E', 'n',
    'N', 'P', 'N', 'e', 'N', 'e', 'N', 'D', 'N', 'E', 'P', 'P', 'P', 'P', 'E', 'N',
    'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'n', 'N', 'N', 'N', 'E', 'E', 'E',
    'E', 'E', 'E', 'E', 'E', 'E', 'E', 'E', 'E', 'E', 'E', 'E', 'E', 'N', 'E', 'E',
    'N', 'N', 'N', 'N', 'N', 'P', 'A', 'P', 'N', 'A', 'P', 'N', 'N', 'E', 'P', 'P',
    'P', 'P', 'P', 'P', 'P', 'P', 'P', 'P', 'P', 'P', 'P', 'P', 'P', 'P', 'P',  0 ,
    'n', 'n', 'n', 'n', 'n', 'P', 'n', 'n', 'n', 'n', 'n', 'n', 'n', 'e', 'n', 'n',
    'n', 'e', 'n', 'n', 'n', 'n', 'p', 'e', 'n', 'p', 'a', 'n', 'n', 'n', 'n', 'n',
    'n', 'n', 'n', 'p', 'n', 'n', 'n', 'n', 'n', 'n', 'n', 'p', 'n', 'N', 'N', 'P',
    'E', 'L', 'e', 'L', 'P', 'L', 'P', 'P', 'N', 'e', 'L', 'L', 'e', 'L', 'L', 'l',
    'n', 'E', 'E', 'E', 'a', 'A', 'n', 'N', 'L', 'L', 'p', 'P', 'N', 'N', 'N', 'N',
    'N', 'N', 'P', 'P', 'E', 'E', 'D', 'D', 'N', 'E', 'P', 'P', 'P', 'P', 'P', 'P',
    // ... reserved ...
};

int bouncer_get_cid(const struct sockaddr_in6 *addr, const char *hostname) {
    // flags + 20 bit
    const unsigned int a1 = ntohl(addr->sin6_addr.s6_addr32[0]);
    const unsigned int a2 = ntohl(addr->sin6_addr.s6_addr32[1]);
    const unsigned int a3 = ntohl(addr->sin6_addr.s6_addr32[2]);
    const unsigned int a4 = ntohl(addr->sin6_addr.s6_addr32[3]);
    const unsigned short port = ntohs(addr->sin6_port);
    int flags = 0;
    if (hostname == NULL || hostname[0] == 0) {
        flags |= BOUNCER_CID_FLAG_NO_RDNS;
    } else if (strcontains(hostname, "crawl") || strcontains(hostname, "bot") || strcontains(hostname, "search") || strcontains(hostname, "scan") || strcontains(hostname, "spider")) {
        flags |= BOUNCER_CID_FLAG_CRAWLER;
    } else if (strcontains(hostname, "dyn") || strcontains(hostname, "pool") ||
               strcontains(hostname, "cust") || strcontains(hostname, "client") ||
               strcontains(hostname, "retail") || strcontains(hostname, "tenant") ||
               strcontains(hostname, "user") ||
               strcontains(hostname, "cpe") || strcontains(hostname, "cpc") ||
               strcontains(hostname, "broad") || strcontains(hostname, "dsl") ||
               strcontains(hostname, "dial") || strcontains(hostname, "ppp") ||
               strcontains(hostname, "cable") ||
               strcontains(hostname, "fiber") || strcontains(hostname, "ftt") ||
               strcontains(hostname, "wireless") ||  strcontains(hostname, "mobile") ||
               strcontains(hostname, "static") || strcontains(hostname, "fixed") ||
               strcontains(hostname, "sub") || strcontains(hostname, "abo") ||
               strcontains(hostname, "isp") || strcontains(hostname, "ips") ||
               strcontains(hostname, "tel") || strends(hostname, ".net") ||
               strcontains(hostname, "speed") ||
               strcontains(hostname, "nat") || strcontains(hostname, "cgn")) {
        flags |= BOUNCER_CID_FLAG_RETAIL;
    }
    if (hostname != NULL && hostname[0] != 0 && (
            strends(hostname, ".net") || strends(hostname, ".eu") ||
            strends(hostname, ".ad") || strends(hostname, ".at") || strends(hostname, ".ax") ||
            strends(hostname, ".ba") || strends(hostname, ".be") || strends(hostname, ".bg") ||
            strends(hostname, ".ch") || strends(hostname, ".cy") || strends(hostname, ".cz") ||
            strends(hostname, ".de") || strends(hostname, ".dk") || strends(hostname, ".ee") ||
            strends(hostname, ".es") || strends(hostname, ".fi") || strends(hostname, ".fo") ||
            strends(hostname, ".fr") || strends(hostname, ".gb") || strends(hostname, ".gg") ||
            strends(hostname, ".gi") || strends(hostname, ".gr") || strends(hostname, ".hr") ||
            strends(hostname, ".hu") || strends(hostname, ".ie") || strends(hostname, ".im") ||
            strends(hostname, ".is") || strends(hostname, ".it") || strends(hostname, ".je") ||
            strends(hostname, ".li") || strends(hostname, ".lt") || strends(hostname, ".lu") ||
            strends(hostname, ".lv") || strends(hostname, ".mc") || strends(hostname, ".mt") ||
            strends(hostname, ".nl") || strends(hostname, ".no") || strends(hostname, ".pl") ||
            strends(hostname, ".pt") || strends(hostname, ".ro") || strends(hostname, ".se") ||
            strends(hostname, ".si") || strends(hostname, ".sk") || strends(hostname, ".sm") ||
            strends(hostname, ".uk") || strends(hostname, ".va"))) {
        flags |= BOUNCER_CID_FLAG_DOMESTIC;
    } else if (hostname != NULL && hostname[0] != 0 &&
            !strends(hostname, ".com") && !strends(hostname, ".org") && !strends(hostname, ".info")) {
        flags |= BOUNCER_CID_FLAG_FOREIGN;
    }
    if (port < 32768) {
        flags |= BOUNCER_CID_FLAG_ODD_PORT;
    }
    if (a1 == 0 && a2 == 0 && a3 == 0x0000ffff) {
        // IPv4
        const unsigned char block = IP4_BLOCKS[a4 >> 24];
        if (block == 0 || (a4 & 0xfff00000) == 0xac100000 || (a4 & 0xffff0000) == 0xc0a80000)
            return -1;
        // compress first octet to 4 bit, and truncate last 4 bits
        return flags | (int)(
            (((a4 >> 8) & 0x000f0000) ^ ((a4 >> 12) & 0x000f0000)) |
             ((a4 >> 8) & 0x0000ff00) |
             ((a4 >> 8) & 0x000000f0) |
            (((a4 >> 8) & 0x0000000f) ^ ((a4 >> 4) & 0x0000000f)));
    } else {
        // IPv6
        flags |= BOUNCER_CID_FLAG_IPV6;
        if ((a1 & 0xffc00000) == 0xfe800000 || (a1 & 0xfe000000) == 0xfc000000)
            return -1;
        const unsigned int n1 = (a1 >> 16) ^ (a1 & 0xffff);
        const unsigned int n2 = (a2 >> 24) ^ ((a2 >> 16) & 0xff) ^ ((a2 >> 8) & 0xff) ^ (a2 & 0xff);
        return flags | (int)((((n1 << 8) & 0xfff00) ^ ((n1 << 4) & 0xf0000)) | n2);
    }
}

static long start = 0;
volatile static long last = 0;
volatile static unsigned short visits[BOUNCER_SLOTS][1048576][5];
static sem_t sem;

static int bouncer_slot(void);

int bouncer_init(void) {
    if (sem_init(&sem, 0, 1) != 0) {
        return -1;
    }
    start = time(NULL) / BOUNCER_SECONDS_PER_SLOT;
    return 0;
}

void bouncer_destroy(void) {
    sem_destroy(&sem);
}

static int bouncer_slot(void) {
    const long slot = time(NULL) / BOUNCER_SECONDS_PER_SLOT;

    while (sem_wait(&sem) != 0) {
        if (errno != EINTR) return -1;
        errno = 0;
    }
    if (slot - last > BOUNCER_SLOTS) {
        memset((void *)visits, 0, sizeof(visits));
    } else  {
        for (long i = last + 1; i <= slot; i++) {
            memset((void *)visits[i % BOUNCER_SLOTS], 0, sizeof(visits[0]));
        }
    }
    sem_post(&sem);

    last = slot;
    return (int)(slot % BOUNCER_SLOTS);
}

int bouncer_authorize(int cid, const char *method, const char *uri, const char *accept, const char *ua, const char *referer, const int mode) {
    const int slot = bouncer_slot();
    if (cid < 0) {
        return 0;
    } else if (streq(method, "GET") && uri[0] == '/' && (
            strstarts(uri, "/.well-known/") || strstarts(uri, "/.sesimos/") ||
            uri[1] == 0 || streq(uri, "/favicon.ico") || (strends(uri, ".txt") && strlen(uri) <= 16))) {
        return 0;
    }

    int flags = cid >> 20;
    cid &= BOUNCER_CID_MASK_ID;
    const int net = cid & 0xfff00;
    int net_success_1h = 0, net_redirect_1h = 0, net_fail_1h = 0, net_other_1h = 0;
    int success_1h = 0, redirect_1h = 0, fail_1h = 0, other_1h = 0;
    int success_5m = 0, redirect_5m = 0, fail_5m = 0, other_5m = 0;
    for (int i = 0; i < BOUNCER_SLOTS; i++) {
        const int s = (slot - i + BOUNCER_SLOTS) % BOUNCER_SLOTS;
        success_1h += visits[s][cid][0];
        redirect_1h += visits[s][cid][1];
        fail_1h += visits[s][cid][2];
        other_1h += visits[s][cid][3];
        flags |= visits[s][cid][4];
        for (int j = 0; j < 256; j++) {
            net_success_1h += visits[s][net | j][0];
            net_redirect_1h += visits[s][net | j][1];
            net_fail_1h += visits[s][net | j][2];
            net_other_1h += visits[s][net | j][3];
        }
        if (i <= 5) {
            success_5m += visits[s][cid][0];
            redirect_5m += visits[s][cid][1];
            fail_5m += visits[s][cid][2];
            other_5m += visits[s][cid][3];
        }
    }

    int rep = 0;
    if (mode == CONFIG_BOUNCER_LAX) rep += 2;
    if (mode == CONFIG_BOUNCER_STRICT) rep -= 1;
    if (flags & BOUNCER_FLAG_NO_RDNS) rep -= 2;
    else if (~flags & BOUNCER_FLAG_DOMESTIC) rep -= 1;
    if (flags & BOUNCER_FLAG_FOREIGN) rep -= 1;
    if (flags & BOUNCER_FLAG_CRAWLER) rep -= 1;
    if (flags & BOUNCER_FLAG_RETAIL) rep += 1;
    if (flags & BOUNCER_FLAG_ODD_PORT) rep -= 3;
    if (flags & BOUNCER_FLAG_IPV6) rep += 3;
    if (flags & BOUNCER_FLAG_ALTERED) rep += 5;
    if (flags & BOUNCER_FLAG_CACHED) rep += 3;
    if (flags & BOUNCER_FLAG_UNK_HOST) rep -= 1;
    if (ua == NULL || ua[0] == 0) rep -= 2;
    if (mode == CONFIG_BOUNCER_STRICT) {
        if (accept == NULL || accept[0] == 0) rep -= 1;
        if (referer == NULL || referer[0] == 0) rep -= 1;
    }
    if (success_1h > 2 && success_1h > fail_1h * 2) rep += 1;

    int limit_net_total_1h, limit_total_1h, limit_fail_5m;
    if (rep > 0 || (mode != CONFIG_BOUNCER_STRICT && rep == 0)) {
        limit_net_total_1h = 12000, limit_total_1h = 6000, limit_fail_5m = 20;
    } else if (mode == CONFIG_BOUNCER_STRICT && streq(method, "GET") && strlen(uri) > 32) {
        limit_net_total_1h = -1, limit_total_1h = -1, limit_fail_5m = -1;
    } else if (rep > -2) {
        limit_net_total_1h = 1200, limit_total_1h = 600, limit_fail_5m = 10;
    } else if (mode == CONFIG_BOUNCER_STRICT) {
        if (flags & BOUNCER_FLAG_ODD_PORT || flags & BOUNCER_FLAG_FOREIGN) {
            limit_net_total_1h = -1, limit_total_1h = -1, limit_fail_5m = -1;
        } else {
            limit_net_total_1h = 12, limit_total_1h = 6, limit_fail_5m = 0;
        }
    } else if (rep > -5) {
        limit_net_total_1h = 300, limit_total_1h = 150, limit_fail_5m = 5;
    } else {
        limit_net_total_1h = 30, limit_total_1h = 15, limit_fail_5m = 0;
    }

    const long diff = slot - start;
    const int mult = diff < 15 ? 4 : diff < 25 ? 3 : diff < 35 ? 2 : 1;
    const int net_total_1h = (net_success_1h + net_redirect_1h + net_fail_1h + net_other_1h) * mult;
    const int total_1h = (success_1h + redirect_1h + fail_1h + other_1h) * mult;

    debug("Reputation: %i (%03x, %s), #reqs: %i/%i (%i/%i), %i/%i;%i", rep, flags,
        mode == CONFIG_BOUNCER_LAX ? "lax" : mode == CONFIG_BOUNCER_STRICT ? "strict" : "default",
        total_1h, limit_total_1h, net_total_1h, limit_net_total_1h, fail_5m, limit_fail_5m, success_5m);

    if (net_total_1h > limit_net_total_1h || total_1h > limit_total_1h) {
        return 3600;
    } else if (fail_5m > limit_fail_5m && fail_5m > success_5m * 2) {
        return 300;
    } else {
        return 0;
    }
}

void bouncer_record(const int cid, const char *method, const status_code_t status_code) {
    const int slot = bouncer_slot();
    if (cid < 0) return;
    const int m = status_code / 100;
    const int i = m == 2 || status_code == 304 ? 0 : m == 3 ? 1 : m == 4 ? 2 : 3;

    while (sem_wait(&sem) != 0) {
        if (errno != EINTR) return;
        errno = 0;
    }

    if ((i == 0 && !streq(method, "GET") && !streq(method, "HEAD") && !streq(method, "TRACE")) || status_code == 101)
        visits[slot][cid & BOUNCER_CID_MASK_ID][4] |= BOUNCER_FLAG_ALTERED;
    if (status_code == 304)
        visits[slot][cid & BOUNCER_CID_MASK_ID][4] |= BOUNCER_FLAG_CACHED;
    if (status_code == 421)
        visits[slot][cid & BOUNCER_CID_MASK_ID][4] |= BOUNCER_FLAG_UNK_HOST;
    if (visits[slot][cid & BOUNCER_CID_MASK_ID][i] != 0xffff)
        visits[slot][cid & BOUNCER_CID_MASK_ID][i]++;

    visits[slot][cid & BOUNCER_CID_MASK_ID][4] |= (cid >> 20) & BOUNCER_FLAG_ODD_PORT;

    sem_post(&sem);
}
