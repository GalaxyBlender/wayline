#include "../wayline.h"
#include <arpa/inet.h>
#include <resolv.h>
#include <stdio.h>
#include <string.h>

// Read the provider's underlying resolver before applying VPN settings.
// Never substitute a public resolver for a missing network configuration.
void wayline_refresh_dns(void) {
    struct __res_state state = {0};
    union res_sockaddr_union servers[MAXNS];
    char addresses[MAXNS * (INET6_ADDRSTRLEN + 12)] = {0};
    if (res_ninit(&state) == 0) {
        int count = res_getservers(&state, servers, MAXNS);
        for (int i = 0; i < count && i < MAXNS; ++i) {
            int family = servers[i].sin.sin_family;
            const void *address;
            if (family == AF_INET) address = &servers[i].sin.sin_addr;
            else if (family == AF_INET6) address = &servers[i].sin6.sin6_addr;
            else continue;
            char text[INET6_ADDRSTRLEN];
            if (inet_ntop(family, address, text, sizeof text)) {
                strcat(addresses, text);
                if (family == AF_INET6 && servers[i].sin6.sin6_scope_id) {
                    char scope[12];
                    snprintf(scope, sizeof scope, "%%%u", servers[i].sin6.sin6_scope_id);
                    strcat(addresses, scope);
                }
                strcat(addresses, " ");
            }
        }
        res_ndestroy(&state);
    }
    wayline_set_dns(addresses);
}
