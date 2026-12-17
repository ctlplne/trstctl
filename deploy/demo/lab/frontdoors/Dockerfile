# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

ARG TRSTCTL_IMAGE=ctlplne-demo-control:local
ARG APACHE_IMAGE=httpd:2.4-alpine3.24@sha256:32bd0639bcc4917ef1fd9363a1d9dd2dd9c498565118b062a10d51e43a5c3a24

FROM ${TRSTCTL_IMAGE} AS trstctl
FROM ${APACHE_IMAGE}

# Alpine 3.24 publishes each architecture separately. Its x86_64 index has
# replaced r32 with r34 while aarch64 still publishes r32. All three packages
# come from the same BusyBox build and must have exactly the same revision.
RUN set -eu; \
    case "$(apk --print-arch)" in \
      x86_64) busybox_ver=1.37.0-r34 ;; \
      *) busybox_ver=1.37.0-r32 ;; \
    esac; \
    apk add --no-cache \
    busybox="$busybox_ver" \
    busybox-binsh="$busybox_ver" \
    ssl_client="$busybox_ver" \
    libexpat=2.11.0-r0 \
    libxml2=2.13.9-r5 \
    nginx=1.30.9-r0 \
    haproxy=3.4.9-r0 \
    caddy=2.11.9-r0 \
    traefik=3.7.1-r2 \
    postgresql16=16.16-r0 \
    postgresql16-client=16.16-r0 \
    openssl=3.5.10-r0 \
    && addgroup -S -g 65532 trstctl \
    && adduser -S -D -H -u 65532 -G trstctl trstctl
COPY --from=trstctl /usr/local/bin/trstctl-agent /usr/local/bin/trstctl-agent
# The same filtered trust bundle the control-plane image ships; the Alpine
# per-root files apk may have added are removed so the bundle is the only store.
RUN rm -rf /etc/ssl/certs/* /usr/share/ca-certificates /usr/local/share/ca-certificates
COPY --from=trstctl /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
# These public configs stay root-owned. A checkout made with umask 077
# must still allow the unprivileged listeners to read them.
COPY --chmod=0444 deploy/demo/lab/frontdoors/httpd-lab.conf /usr/local/apache2/conf/extra/httpd-lab.conf
COPY --chmod=0444 deploy/demo/lab/frontdoors/nginx.conf /etc/nginx/nginx.conf
COPY deploy/demo/lab/frontdoors/haproxy.cfg /lab/haproxy.cfg
COPY deploy/demo/lab/frontdoors/Caddyfile /lab/Caddyfile
COPY deploy/demo/lab/frontdoors/traefik-dynamic.yml /lab/traefik-dynamic.template.yml
COPY deploy/demo/lab/frontdoors/traefik-static.yml /lab/traefik-static.yml
COPY deploy/demo/lab/frontdoors/postgresql.conf /lab/postgresql.conf
COPY deploy/demo/lab/frontdoors/host-exec-profile.json /lab/host-exec-profile.json
COPY deploy/demo/lab/frontdoors/host-exec-profile-customer.json /lab/host-exec-profile-customer.json
COPY deploy/demo/lab/frontdoors/reload-haproxy /lab/reload-haproxy
COPY deploy/demo/lab/frontdoors/entrypoint.sh /lab/entrypoint.sh

RUN set -eu; \
    sed -i \
      -e 's/^Listen 80$/Listen 10443/' \
      -e 's/^#LoadModule socache_shmcb_module/LoadModule socache_shmcb_module/' \
      -e 's/^#LoadModule ssl_module/LoadModule ssl_module/' \
      -e 's/^User www-data$/User #65532/' \
      -e 's/^Group www-data$/Group #65532/' \
      /usr/local/apache2/conf/httpd.conf; \
    printf '\nInclude conf/extra/httpd-lab.conf\n' >> /usr/local/apache2/conf/httpd.conf; \
    install -d -m 0700 -o 65532 -g 65532 /lab/state /lab/tls /lab/run /lab/state/rollbacks /lab/state/customer /lab/state/customer/rollbacks /lab/tls/customer-edge; \
    chown -R 65532:65532 /lab /usr/local/apache2/logs /var/lib/nginx /var/log/nginx; \
    chmod 0500 /lab/entrypoint.sh /lab/reload-haproxy

USER 65532:65532
RUN --network=none for config in /usr/local/apache2/conf/extra/httpd-lab.conf /etc/nginx/nginx.conf; do \
        test -r "$config" && test ! -w "$config" || exit 1; \
    done
WORKDIR /lab
EXPOSE 10443 10444 10445 10446 10447 10448 10449
ENTRYPOINT ["/lab/entrypoint.sh"]
