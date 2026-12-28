# LAB-ONLY INTENTIONALLY VULNERABLE
FROM nginx:1.27-alpine

RUN mkdir -p /usr/share/nginx/html/backup /etc/nginx/http.d && \
    echo "sample backup placeholder (lab only)" > /usr/share/nginx/html/backup/readme.txt && \
    printf 'server {\n    listen 80;\n    server_name localhost;\n    server_tokens on;\n\n    location /health {\n        access_log off;\n        return 200 "ok\\n";\n    }\n\n    location /backup/ {\n        root /usr/share/nginx/html;\n        autoindex on;\n    }\n\n    location / {\n        root /usr/share/nginx/html;\n        index index.html;\n    }\n}\n' > /etc/nginx/http.d/default.conf && \
    rm -f /etc/nginx/conf.d/default.conf && \
    printf 'http {\n    include /etc/nginx/mime.types;\n    default_type application/octet-stream;\n    sendfile on;\n    keepalive_timeout 65;\n    include /etc/nginx/http.d/*.conf;\n}\nevents {\n    worker_connections 128;\n}\n' > /etc/nginx/nginx.conf

HEALTHCHECK --interval=5s --timeout=3s --retries=5 --start-period=5s \
    CMD wget -qO- http://127.0.0.1/health || exit 1

EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
