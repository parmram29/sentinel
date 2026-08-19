# Sentinel

sentinel-production-a5ff.up.railway.app <<< link

## Running locally

```bash
git clone https://github.com/parmram29/sentinel.git
cd sentinel
npm install
```

Create a `.env` file in the project root:


Then build and start:

```bash
npm run build
npm start
```

The app runs at `http://localhost:3000`.

### Sharing a live link without hosting

To give someone a public URL pointing at your local server:

```bash
# Cloudflare Tunnel — free, no signup required
cloudflared tunnel --url http://localhost:3000
```

This prints a public `https://xxxx.trycloudflare.com` URL that forwards to your local server for as long as the tunnel stays running.
