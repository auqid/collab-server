import { Server } from "@hocuspocus/server";
import { Redis } from "@hocuspocus/extension-redis";
import { loadConfig } from "./config.js";
import { createDjangoApiClient } from "./djangoApi.js";
import { createCollabHooks } from "./hooks.js";
async function start() {
    const config = loadConfig();
    const apiClient = createDjangoApiClient(config);
    const hooks = createCollabHooks({ config, apiClient });
    const extensions = [];
    if (config.redisEnabled) {
        extensions.push(new Redis({
            host: config.redisHost,
            port: config.redisPort,
            options: config.redisPassword
                ? { password: config.redisPassword }
                : undefined,
            prefix: config.redisPrefix,
        }));
    }
    if (!config.redisEnabled) {
        // eslint-disable-next-line no-console
        console.warn("[collab-server] Redis extension disabled; running in single-instance mode only.");
    }
    const server = new Server({
        port: config.port,
        address: config.host,
        debounce: config.storeDebounceMs,
        maxDebounce: config.storeMaxDebounceMs,
        extensions,
        ...hooks,
    }, {
        maxPayload: config.wsMaxPayloadBytes,
    });
    await server.listen(config.port);
    // eslint-disable-next-line no-console
    console.log(`[collab-server] listening on ${config.host}:${config.port} (django=${config.djangoBaseUrl})`);
}
start().catch((error) => {
    // eslint-disable-next-line no-console
    console.error("[collab-server] startup failed:", error);
    process.exit(1);
});
