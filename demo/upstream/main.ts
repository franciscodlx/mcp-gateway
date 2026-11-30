import { createDemoUpstreamApp } from './app.js';

const port = Number(process.env['PORT'] ?? 7401);
const apiKey = process.env['UPSTREAM_API_KEY'] ?? 'demo-upstream-key';

createDemoUpstreamApp(apiKey).listen(port, '0.0.0.0', () => {
  console.log(`Upstream MCP demo en http://localhost:${port} (/hr/mcp, /finance/mcp)`);
});
