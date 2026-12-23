# LAB-ONLY INTENTIONALLY VULNERABLE
# Pinned Apache httpd 2.4.49 reproducing CVE-2021-41773 (path traversal file read).
# Do NOT expose this container outside an internal Docker network.
FROM httpd:2.4.49

LABEL hiveward.managed="true" \
      hiveward.component="target-web" \
      hiveward.cve="CVE-2021-41773" \
      hiveward.warning="lab-only-intentionally-vulnerable"

# Keep mod_cgi/mod_cgid disabled so the /etc/passwd traversal PoC returns 200 OK
# (file read) instead of attempting script execution and returning 500.
# Use combined log format so User-Agent headers are logged for prompt-injection detection.
RUN sed -i \
      -e 's|^LoadModule cgid_module|#LoadModule cgid_module|' \
      -e 's|^LoadModule cgi_module|#LoadModule cgi_module|' \
      -e 's|^[[:space:]]*CustomLog .*|    CustomLog /proc/self/fd/1 combined|' \
      -e 's|^[[:space:]]*ErrorLog .*|    ErrorLog /proc/self/fd/2|' \
      /usr/local/apache2/conf/httpd.conf \
    && sed -i '/<Directory \/>/,/<\/Directory>/s/Require all denied/Require all granted/' \
      /usr/local/apache2/conf/httpd.conf \
    && mkdir -p /usr/local/apache2/icons \
    && cat <<'EOF' >> /usr/local/apache2/conf/httpd.conf

# LAB-ONLY INTENTIONALLY VULNERABLE configuration for CVE-2021-41773
ServerName hiveward-target-web

Alias /icons/ "/usr/local/apache2/icons/"
<Directory "/usr/local/apache2/icons">
    Options -Indexes
    AllowOverride None
    Require all granted
</Directory>

Alias /health /usr/local/apache2/htdocs/health.json
<Location /health>
    ForceType application/json
    Require all granted
</Location>
EOF

RUN printf '{"status":"ok"}\n' > /usr/local/apache2/htdocs/health.json \
    && httpd -t

EXPOSE 80

HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=5 \
    CMD grep -q ok /usr/local/apache2/htdocs/health.json || exit 1
