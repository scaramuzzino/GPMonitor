FROM python:3.12-slim

# ssh client + sshpass (installazione automatica della sonda con password usa-e-getta)
# nmap: scansione porte/servizi/OS dei server (solo binario di sistema, niente pip)
# + git/cloc/universal-ctags: analisi codice per progetto (righe/linguaggi/funzioni)
# + trivy: SBOM (CycloneDX) + vulnerabilità/licenze per la conformità NIS2 (DB CVE aggiornato via internet)
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client sshpass nmap git cloc universal-ctags ca-certificates curl \
 && curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin \
 && apt-get purge -y curl && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
# monitor-probe.py serve al collector per l'auto-install (endpoint /api/enroll)
COPY app.py authx.py transfers.py portal.py portal_users.py e2e.js dl.js sai_engine.py fleet_kpi.py fleet_agents.py fleet_report.py remediation.py dashboard.html login.html monitor-probe.py monitor-probe-macos.py monitor-probe-windows.ps1 /app/

# nessuna dipendenza pip: tutto stdlib
EXPOSE 8888
CMD ["python3", "-u", "/app/app.py"]
