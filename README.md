# Cloudbreak Pipeline -- Metadata

![banner](banner.jpeg)

**Difficulty: Intermediate tier.** The third box of **Cloudbreak
Pipeline**, a new 8-tier red-team game -- a separate ladder from
[The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating cloud-native/DevOps-flavored red-team
engagement against the fictional "Nimbus Freight" logistics startup.

This box: a real SSRF vulnerability (a vendor-invoice preview app's
`/fetch` proxy) pivoted to a fake cloud instance metadata service
(IMDS, bound to the real link-local address `169.254.169.254`) to
steal a role's temporary credentials, then a small fake Secrets
Manager that those stolen credentials unlock, recovering an SSH
password. SSH foothold, then a sudo/GTFOBins (`nmap`) privilege
escalation to root. 10 real flags, no decoys.

> "Somebody built a feature. Nobody asked what it could reach." —
> Dana Okafor's note on Ticket 3; see [`STORY.md`](STORY.md) for the
> full case file.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/app/`, the per-team `CTF_SECRET`/HMAC
flag scheme) which the orchestrator pulls in as a git submodule under
its own `boxes-src/cloudbreak-intermediate-metadata/`.

To build and run it standalone for testing:
```bash
cd docker
docker build -t ctf-boxes/cloudbreak-intermediate-metadata:latest .
docker run -d --cap-add NET_ADMIN \
    -e CTF_SECRET=<any-string> -p 5000:5000 -p 22:22 \
    ctf-boxes/cloudbreak-intermediate-metadata:latest
```

Note the required `--cap-add NET_ADMIN` -- the fake metadata service
needs it to bind `169.254.169.254` on the container's own loopback
interface, the same way a real cloud instance already has it
configured.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
