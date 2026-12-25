# VulnCorp Helpdesk — private Docker lab

This deployment runs the intentionally vulnerable VulnCorp Helpdesk application as a **private training target**. It is designed for a lab machine that students reach over a campus LAN or a private overlay network such as Tailscale.

Do not publish this vulnerable application directly to the internet. Do not use real credentials, personal data, or production systems in this lab.

## Security properties

- The web port is published only on host loopback: `127.0.0.1:8080`.
- Tailscale Serve can proxy the loopback service to authenticated devices in your tailnet over HTTPS. Do not enable Tailscale Funnel.
- The web and database containers share an internal Docker network with external connectivity disabled.
- The application connects as a dedicated `vulnapp` database user, not MariaDB root.
- Database passwords are generated locally into an ignored `.env` file with owner-only permissions. They are not committed to Git.
- The database has a named volume so it survives container recreation. Remove that volume only when you intend to wipe student data.
- The web container has resource and process limits, and Apache's upload directory is writable only by the application user.

These controls reduce exposure; they do not make the deliberately vulnerable application safe for production. Keep the host patched, restrict who can join the tailnet, and use a dedicated lab machine where possible.

## Requirements

- A supported Linux host (recommended) with Docker Engine and the Docker Compose plugin.
- Git and OpenSSL.
- For remote students: Tailscale installed and connected on the host and each student's device. Enable MagicDNS and HTTPS certificates for Tailscale Serve.

## Start the lab

From a terminal on the lab host:

```bash
git clone https://github.com/idorenyinbassey/VulnCorp-Helpdesk.git
cd VulnCorp-Helpdesk/docker
sh ./init-local-env.sh
docker compose up -d --build
```

The initialization script generates two independent random 256-bit passwords and writes them to `docker/.env` with mode `0600`. It refuses to overwrite an existing file. Keep this file private and do not send its contents to anyone.

Open **http://127.0.0.1:8080/** on the lab host. The database is initialized from the repository's `db_setup.sql` on its first start. Use the documented seeded training accounts from the main README; these accounts are intentionally weak and must remain confined to this isolated lab.

Useful commands (run from `docker/`):

```bash
docker compose ps
docker compose logs --tail=100
docker compose stop
docker compose start
```

To rebuild the web image after pulling code changes:

```bash
git pull --ff-only
docker compose up -d --build
```

## Give remote students private access with Tailscale

1. Install Tailscale on the lab host and each student device, and enroll them in the same tailnet.
2. Configure your tailnet access policy so only the intended student group or explicitly approved users can reach the lab host. Do not rely on the tailnet's default policy for a class.
3. On the lab host, run:

   ```bash
   tailscale serve --bg 8080
   tailscale serve status
   ```

4. Tailscale prints an HTTPS `*.ts.net` address available within your tailnet. Share that address only with enrolled students.
5. Confirm that an enrolled student can open the lab, and that a device outside the tailnet cannot.
6. Never run `tailscale funnel` for this application. Funnel is the public-internet sharing feature; Serve is the tailnet-only feature.

Tailscale Serve forwards to the host's loopback port, so the Docker-published port remains unavailable directly on the LAN and public interfaces. See the official [Tailscale private Docker server guide](https://tailscale.com/docs/solutions/host-private-server-docker) and [Tailscale Serve documentation](https://tailscale.com/docs/features/tailscale-serve).

For a campus LAN instead of Tailscale, do not change the Docker binding to `0.0.0.0` casually. If you choose LAN access, explicitly bind to a private host address and enforce a default-deny host firewall that permits only the campus subnet.

## Student accounts and reset procedure

- Give each student an individual application account; do not share the seeded admin account.
- Keep the tailnet membership list and application account list limited to the current class.
- Use disposable exercise data only.
- To stop the lab without deleting its database:

  ```bash
  docker compose down
  ```

- To permanently erase the database and its student data, then start with a fresh schema:

  ```bash
  docker compose down -v
  docker compose up -d --build
  ```

The last command deletes the named database volume. Back up nothing unless you intentionally need to retain training records.

## Operational notes

- Containers have no general outbound network access on the internal Docker network. This is intentional: exercises should target the lab application itself, not other internet hosts.
- The host still needs internet access to pull Docker images and update the source before the containers start.
- If students need exercises that require outbound callbacks or access to other lab targets, design a separate, explicitly scoped lab network rather than enabling unrestricted egress on this deployment.
- The application remains intentionally vulnerable. Do not connect it to production databases, shared infrastructure, or services containing real data.
