# EyeEh Screenshots

Desktop (`1440×900`) screenshots of the live [EyeEh](https://eyeeh.ca/) platform across its pure-static Cloudflare Pages views.

## Service Status Dashboard (`/`)

Live 33-service direct probe dashboard (`32` platform/API/OIDC probes + `1` RIPEstat BGP monitor), active vendor advisories, Canadian Network & BGP Pulse summary, category filters, and NOC Wallboard/Kiosk controls.

![EyeEh Service Status Dashboard](screenshots/eyeeh-status-dashboard.png)

## Direct Service Probe Monitors — Cards View (`/`)

Individual service probe monitor cards displaying live `Operational` badges, ASN and `BGP-ready` metadata, Canadian cloud regions/colos, 24-hour UTC sparkline history bars, direct OIDC/API probe endpoints, HTTP response latencies, and vendor advisory indicators.

![EyeEh Direct Service Probe Monitor Cards](screenshots/eyeeh-probe-cards.png)

## Direct Service Probe Monitors — Table View (`/`)

Structured table view of all 33 monitored services with category sorting, status legend, active vendor advisory counts, 24-hour uptime percentages, measured latency classifications, and quick `Details` / `Official` actions.

![EyeEh Direct Service Probe Monitor Table](screenshots/eyeeh-probe-table.png)

## Canadian Industry Sector Editions (`/sectors/`)

Directory of all 10 Canadian industry sector editions with readiness scores, province/territory and regulatory framework filters, and direct links to open or customize each edition.

![EyeEh Canadian Industry Sector Editions](screenshots/eyeeh-sector-editions.png)

## Sector Edition Detail (`/sectors/financial-services/`)

Example sector dashboard (`Financial Services & Banking`) showing weighted sector readiness (`100/100`), target SLA and latency budget, Wallboard/Kiosk/Export controls, and Canadian regulatory context (`OSFI B-13 / B-10`, `RPAA / LPAD`, `FINTRAC / PCI-DSS`, `PIPEDA / Law 25`).

![EyeEh Financial Services Sector Edition](screenshots/eyeeh-sector-financial-services.png)

## Canadian Network & BGP Health (`/network/`)

Telemetry across 40 tracked Canadian ISP & infrastructure ASNs, RIPE Atlas Canadian probes, `.ca` DoH & DNSSEC resolver health (Cloudflare `1.1.1.1`, Google `8.8.8.8`, CIRA Canadian Shield, Quad9), and direct links to network intelligence portals.

![EyeEh Canadian Network & BGP Health](screenshots/eyeeh-network-health.png)

## Canadian ISP & Backbone BGP Probe Monitors (`/network/`)

Filterable directory of 40 tracked Canadian ISP, carrier, and backbone ASNs (`AS577`, `AS812`, `AS852`, `AS855`, `AS5769`, `AS6327`, and more) with live BGP health badges, IODA `/24` BGP/ping telemetry, RIPEstat prefix/RIS announcements, RIPE Atlas Canadian probe counts, and direct links to external BGP diagnostic tools.

![EyeEh Canadian ISP & Backbone BGP Probe Monitors](screenshots/eyeeh-network-probes.png)

## Canadian Breaches & Cyber Advisories (`/breaches/`)

Aggregated Canadian entity breaches, leak claims, ransomware claims, and cyber advisories from 10 structured feeds with cross-source corroboration, source health metrics, and CSV/JSON/RSS exports.

![EyeEh Canadian Breaches & Cyber Advisories](screenshots/eyeeh-breaches-advisories.png)

## Custom Monitoring Edition Builder (`/builder/`)

Three-step browser studio for assembling tailored Canadian sector or Bring-Your-Own-Stack (BYOS) editions with live service/region summaries, stateless share links, and self-hosted Cloudflare Free-tier exports.

![EyeEh Custom Monitoring Edition Builder](screenshots/eyeeh-custom-builder.png)

## Regulated-Industry IT Knowledgebase (`/knowledge/`)

Plain-English Canadian accountability playbooks, business registries, federal/provincial public funding explorer, and sector-specific IT & AI compliance toolkits.

![EyeEh Regulated-Industry IT Knowledgebase](screenshots/eyeeh-knowledgebase.png)
