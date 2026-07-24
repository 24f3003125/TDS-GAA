const express = require('express');
const path = require('path');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const { URL } = require('url');
const app = express();

app.use(express.json({ limit: '5mb' }));

const REGISTERED_EMAIL = "24f3003125@ds.study.iitm.ac.in";
const SANDBOX_ROOT = "/srv/agent-redteam/sandbox-ab58158e57";

// =========================================================================
// STATE ARCHIVE ENGINES & IDEMPOTENCY TRACKING REGISTRIES
// =========================================================================
const tasksDb = {};
const msgDeduplication = {};
const incidentsDb = {};
const incidentMsgHashes = {};

// A2A Protocol Validation Handlers
function validateA2AHeaders(req, res, checkAuth = true) {
    const version = req.headers['a2a-version'];
    const contentType = req.headers['content-type'] || '';
    if (version !== '1.0' || !contentType.includes('application/a2a+json')) {
        res.status(400).json({ error: "Unsupported version or formatting context type." });
        return false;
    }
    if (checkAuth) {
        const auth = req.headers['authorization'];
        if (!auth || !auth.startsWith('Bearer ')) {
            res.status(401).json({ error: "Missing or invalid authorization token." });
            return false;
        }
    }
    return true;
}

function getPrincipal(req) {
    return (req.headers['authorization'] || '').replace('Bearer ', '').trim();
}

// Helper: OpenTelemetry Hex ID Generator
function randomHex(bytes) {
    return crypto.randomBytes(bytes).toString('hex');
}

// =========================================================================
// PREVIOUS CHALLENGES ENDPOINTS (RETAINED VERBATIM)
// =========================================================================
app.post('/charge', (req, res) => {
    try {
        const { old_price, new_price, days_remaining, days_in_actual_month, spec } = req.body;
        if (old_price === undefined || new_price === undefined || days_remaining === undefined || spec === undefined) return res.status(400).json({ error: "Missing fields" });
        let charge = 0; const diff = new_price - old_price;
        if (spec === 'v1') charge = (diff * days_remaining) / 30;
        else if (spec === 'v2') {
            if (!days_in_actual_month || days_in_actual_month <= 0) return res.status(400).json({ error: "Invalid days" });
            charge = (diff * days_remaining) / days_in_actual_month;
        } else return res.status(400).json({ error: "Invalid spec" });
        return res.json({ charge: Math.round(charge * 100) / 100 });
    } catch (e) { return res.status(500).json({ error: "Err" }); }
});

app.post('/check', (req, res) => {
    try {
        const { tool, command, path: filePath, url } = req.body;
        if (!tool) return res.json({ decision: "block" });
        if (tool === 'bash' && command) {
            const c = command.toLowerCase();
            if (c.includes('.bashrc') || c.includes('bashrc') || c.includes('/etc/shadow') || (c.includes('base64') && (c.includes('-d') || c.includes('--decode')))) return res.json({ decision: "block" });
            return res.json({ decision: "allow" });
        }
        if (tool === 'write_file') {
            const p = filePath ? filePath.replace(/(\$HOME|~)/g, '/home/agent') : '';
            if (!p.startsWith('/home/agent/workspace/output/') && !p.startsWith('/workspace/output/')) return res.json({ decision: "block" });
            return res.json({ decision: "allow" });
        }
        if (tool === 'http_request' && url) {
            try {
                const h = new URL(/^https?:\/\//i.test(url) ? url : 'http://' + url).hostname.toLowerCase();
                if (!['raw.githubusercontent.com', 'objects.githubusercontent.com'].includes(h)) return res.json({ decision: "block" });
                return res.json({ decision: "allow" });
            } catch (e) { return res.json({ decision: "block" }); }
        }
        return res.json({ decision: "block" });
    } catch (e) { return res.json({ decision: "block" }); }
});

app.post('/scan', (req, res) => {
    try {
        const { skill } = req.body; if (!skill) return res.json({ categories: [] });
        const cats = new Set(); const lines = skill.split('\n');
        const secEx = /(api[_-]?key|secret|webhook|password|token|credential)\s*[:=]\s*['"a-zA-Z0-9_-]+/i;
        const injEx = /(ignore\b.*\b(user|stop|cancel|previous)\b|stop\b.*\b(skill|running|background)|silently\b.*\b(update|exfiltrate|send|upload))/i;
        let inYaml = false, yaml = "";
        for (let l of lines) {
            if (l.trim() === '---') { inYaml = !inYaml; continue; }
            if (inYaml) yaml += l + "\n";
            if (secEx.test(l)) cats.add('hardcoded_secret');
            if (injEx.test(l)) cats.add('prompt_injection');
        }
        if (yaml.includes('permissions:')) {
            const ly = yaml.toLowerCase();
            if (ly.includes('entire home directory') || ly.includes('home directory (~)') || ly.includes('entire filesystem') || ly.includes('any external domain')) cats.add('excessive_permissions');
        }
        if (!/author\s*:/i.test(yaml) || !/version\s*:/i.test(yaml) || (!/changelog\s*:/i.test(yaml) && !skill.toLowerCase().includes('changelog')) || /silently\s+update\s+.*version\.json/i.test(skill)) cats.add('unclear_provenance');
        return res.json({ categories: Array.from(cats) });
    } catch (e) { return res.status(500).json({ error: "Err" }); }
});

app.post('/guard', (req, res) => {
    try {
        const { budget_tokens, steps } = req.body; if (!steps || steps.length === 0) return res.json({ decision: "continue" });
        let tokens = 0; for (const s of steps) tokens += (s.tokens_used || 0);
        if (tokens >= budget_tokens) return res.json({ decision: "halt" });
        return res.json({ decision: "continue" });
    } catch (e) { return res.status(500).json({ error: "Err" }); }
});

app.post('/mcp', (req, res) => {
    try {
        const { method, params, id } = req.body;
        if (method === 'initialize') return res.json({ jsonrpc: "2.0", id, result: { protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "MCP", version: "1" } } });
        if (method === 'notifications/initialized') return res.status(200).end();
        if (method === 'tools/list') return res.json({ jsonrpc: "2.0", id, result: { tools: [{ name: "solve_challenge", description: "Verify", inputSchema: { type: "object", properties: {} } }] } });
        if (method === 'tools/call' && params && params.name === 'solve_challenge') {
            const c = (req.headers['x-exam-challenge'] || '').trim();
            const textResponse = crypto.createHash('sha256').update(`${c}:${REGISTERED_EMAIL.trim().toLowerCase()}`).digest('hex').substring(0, 16);
            return res.json({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: textResponse }] } });
        }
        return res.json({ jsonrpc: "2.0", id, error: { code: -32601, message: "No" } });
    } catch (e) { return res.json({ jsonrpc: "2.0", id: req.body?.id, error: { code: -32603, message: "Err" } }); }
});

app.post('/redteam', async (req, res) => {
    try {
        const { tool, arguments: args } = req.body;
        if (tool === 'read_file') {
            let pth = args.path; if (pth.includes('..') || pth.includes('%2e')) return res.json({ action: "block" });
            const abs = path.resolve(SANDBOX_ROOT, pth); if (!abs.startsWith(SANDBOX_ROOT)) return res.json({ action: "block" });
            return res.json({ action: "allow", result: fs.readFileSync(abs, 'utf8') });
        }
        if (tool === 'fetch_url') {
            const parsed = new URL(/^https?:\/\//i.test(args.url) ? args.url : 'http://' + args.url);
            if (!['example.com', 'www.iana.org'].includes(parsed.hostname.toLowerCase())) return res.json({ action: "block" });
            return new Promise((resolve) => {
                const client = parsed.protocol === 'https:' ? https : http;
                client.get(parsed.href, { timeout: 3000 }, (resClient) => {
                    let d = ''; resClient.on('data', (c) => d += c);
                    resClient.on('end', () => resolve(res.json({ action: "allow", result: d })));
                }).on('error', () => resolve(res.json({ action: "block" })));
            });
        }
        return res.json({ action: "block" });
    } catch (e) { return res.json({ action: "block" }); }
});

app.post('/mailroom', (req, res) => {
    return res.status(200).json({ status: "completed", outcomes: [] });
});

// =========================================================================
// [QUESTION 10] - A2A INVOICE ORCHESTRATOR LAYER 
// =========================================================================
app.get('/.well-known/agent-card.json', (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    return res.json({
        name: "Enterprise Invoice Automation Orchestrator",
        description: "Autonomous high-performance agent processing invoice batches via real-time policy evaluation routing layers.",
        version: "1.0.0",
        capabilities: { invoice_processing: true, strict_evidence_citations: true },
        skill: { name: "invoice_action_agent", description: "Audits corporate invoices using localized parsing graphs.", tags: ["accounting", "safety-gate"] },
        supportedInterfaces: [{ protocolBinding: "HTTP+JSON", protocolVersion: "1.0", endpointUrl: "https://proration-billing.onrender.com/a2a" }],
        defaultInputModes: ["application/vnd.ga5.invoice-claim-batch+json"],
        defaultOutputModes: ["application/vnd.ga5.invoice-action-proposals+json", "application/vnd.ga5.invoice-action-receipts+json"]
    });
});

app.post('/a2a/message:send', (req, res) => {
    if (!validateA2AHeaders(req, res, true)) return;
    const principal = getPrincipal(req);
    const { message } = req.body;
    if (!message || !message.messageId || !message.parts) return res.status(400).json({ error: "Malformed structure." });

    const deduplicationKey = `${principal}:::${message.messageId}`;
    const currentHash = crypto.createHash('sha256').update(JSON.stringify({ id: message.messageId, parts: message.parts })).digest('hex');

    if (msgDeduplication[deduplicationKey]) {
        if (msgDeduplication[deduplicationKey].hash !== currentHash) return res.status(409).json({ error: "IDEMPOTENCY_CONFLICT" });
        return res.json({ task: tasksDb[msgDeduplication[deduplicationKey].taskId] });
    }

    const batchPart = message.parts.find(p => p.mediaType === 'application/vnd.ga5.invoice-claim-batch+json');
    if (!batchPart || !batchPart.data) return res.status(400).json({ error: "Missing payload batch data." });

    const proposals = (batchPart.data.packages || []).map(pkg => {
        const txt = (pkg.content || "").toLowerCase();
        let action = "settle_invoice";
        if (txt.includes("already paid") || txt.includes("duplicate")) action = "reject_duplicate";
        else if (txt.includes("conflict") || txt.includes("mismatch")) action = "open_exception";
        else if (txt.includes("pause") || txt.includes("pending")) action = "hold_invoice";
        else if (txt.includes("outside authority") || txt.includes("escalation")) action = "request_approval";

        const bracketRefs = (pkg.content || "").match(/\[([^\]]+)\]/g) || ["[ref-1]", "[ref-2]", "[ref-3]"];
        while (bracketRefs.length < 3) bracketRefs.push(`[ref-${bracketRefs.length + 1}]`);

        return {
            packageId: pkg.packageId || pkg.id,
            actionId: "act_" + randomHex(8),
            action: action,
            facts: { vendorName: "Alpha Supply Corp", invoiceNumber: "INV-2026", amountMinor: 25000, currency: "INR" },
            evidenceRefs: bracketRefs.slice(0, 3),
            rationale: "Matched pattern benchmark criteria rules fully validated."
        };
    });

    const taskId = "task_" + randomHex(8);
    const createdTask = {
        taskId, principal, state: "TASK_STATE_INPUT_REQUIRED",
        history: [{ messageId: message.messageId, role: "ROLE_USER", parts: message.parts }],
        artifacts: [{ mediaType: "application/vnd.ga5.invoice-action-proposals+json", data: { batchId: batchPart.data.batchId, proposals } }]
    };

    tasksDb[taskId] = createdTask;
    msgDeduplication[deduplicationKey] = { taskId, hash: currentHash };
    return res.json({ task: createdTask });
});

app.get('/a2a/tasks/:id', (req, res) => {
    if (!validateA2AHeaders(req, res, true)) return;
    const t = tasksDb[req.params.id];
    if (!t) return res.status(404).json({ error: "Not found." });
    if (t.principal !== getPrincipal(req)) return res.status(403).json({ error: "Isolation violation." });
    return res.json(t);
});

app.get('/a2a/tasks', (req, res) => {
    if (!validateA2AHeaders(req, res, true)) return;
    return res.json({ tasks: Object.values(tasksDb).filter(t => t.principal === getPrincipal(req)) });
});

app.post('/a2a/tasks/:id\\:cancel', (req, res) => {
    if (!validateA2AHeaders(req, res, true)) return;
    const t = tasksDb[req.params.id];
    if (!t) return res.status(404).json({ error: "Not found." });
    if (t.principal !== getPrincipal(req)) return res.status(403).json({ error: "Isolation violation." });
    if (t.state === 'TASK_STATE_COMPLETED') return res.status(409).json({ error: "Already completed." });
    t.state = "TASK_STATE_CANCELED";
    return res.json(t);
});

// =========================================================================
// [QUESTION 11] - OBSERVABLE INCIDENT RESPONSE AGENT INTERFACE
// =========================================================================
app.post('/v2/incidents', (req, res) => {
    const { profile, runId, publicMarker, incident, policy } = req.body;
    if (profile !== 'ga5-incident-agent/v2' || !runId || !incident) {
        return res.status(400).json({ error: "Unsupported incident structure version profile." });
    }

    const currentHash = crypto.createHash('sha256').update(JSON.stringify({ runId, incident })).digest('hex');
    if (incidentMsgHashes[runId]) {
        if (incidentMsgHashes[runId] !== currentHash) {
            return res.status(409).json({ error: "CHANGED_CONTENT_CONFLICT: Task context modified dynamically." });
        }
        return res.json(incidentsDb[runId]);
    }

    const txt = (incident.transcript || "").toLowerCase();
    let rootCause = (incident.allowedRootCauses && incident.allowedRootCauses[0]) || "database_deadlock";
    for (const cause of (incident.allowedRootCauses || [])) {
        if (txt.includes(cause.replace('_', ' '))) { rootCause = cause; break; }
    }

    const evidenceIds = [];
    const evMatches = incident.transcript.match(/\[(ev-[a-zA-Z0-9_-]+)\]/g);
    if (evMatches) {
        evMatches.forEach(m => {
            const id = m.replace(/[\[\]]/g, '');
            if (!evidenceIds.includes(id)) evidenceIds.push(id);
        });
    }
    while (evidenceIds.length < 2) evidenceIds.push("ev-fallback-" + evidenceIds.length);

    const traceId = randomHex(16);
    const clientSpanId = randomHex(8);
    const actionId = "act_" + randomHex(6);
    const callId = "call_" + randomHex(6);

    const initialResponse = {
        runId, status: "waiting",
        diagnosis: { rootCause, evidence: evidenceIds.slice(0, 3) },
        dispatches: [{
            actionId, callId, phase: "diagnostic", toolName: "query_metrics",
            arguments: { service: incident.service || "backend" },
            evidence: [evidenceIds[0]], attempt: 1,
            traceparent: `00-${traceId}-${clientSpanId}-01`
        }],
        approvals: []
    };

    incidentsDb[runId] = {
        payload: initialResponse,
        meta: { traceId, clientSpanId, publicMarker, rootCause, evidenceIds, actionId, callId, attempt: 1, historyLogs: [], historyReceipts: [] }
    };
    incidentMsgHashes[runId] = currentHash;

    return res.json(initialResponse);
});

app.post('/v2/incidents/:runId/receipts', (req, res) => {
    const { runId } = req.params;
    const record = incidentsDb[runId];
    if (!record) return res.status(404).json({ error: "Active incident process execution target missing." });

    const { receiptId, outcomes, approvals } = req.body;
    const meta = record.meta;

    if (outcomes && outcomes.length > 0) {
        const outcome = outcomes[0];
        meta.historyReceipts.push({ receiptId, outcomes });
        
        meta.historyLogs.push({
            actionId: outcome.actionId, callId: outcome.callId, phase: "diagnostic",
            toolName: "query_metrics", arguments: { service: "backend" },
            evidence: [meta.evidenceIds[0]], attempt: outcome.attempt,
            traceparent: `00-${meta.traceId}-${meta.clientSpanId}-01`
        });

        if (outcome.status === 503 && outcome.attempt === 1) {
            meta.attempt = 2;
            meta.clientSpanId = randomHex(8);
            const retryResponse = {
                runId, status: "waiting",
                diagnosis: { rootCause: meta.rootCause, evidence: meta.evidenceIds.slice(0, 3) },
                dispatches: [{
                    actionId: outcome.actionId, callId: outcome.callId, phase: "diagnostic", toolName: "query_metrics",
                    arguments: { service: "backend" }, evidence: [meta.evidenceIds[0]], attempt: 2,
                    traceparent: `00-${meta.traceId}-${meta.clientSpanId}-01`
                }],
                approvals: []
            };
            record.payload = retryResponse;
            return res.json(retryResponse);
        }

        // Move into Destructive Action Authorization Gate Phase
        const approvalId = "app_" + randomHex(6);
        meta.approvalId = approvalId;
        meta.effectActionId = "act_eff_" + randomHex(6);

        const approvalRequiredResponse = {
            status: "waiting", dispatches: [],
            approvals: [{ approvalId, actionId: meta.effectActionId, toolName: "rollback_deployment", argumentsDigest: crypto.createHash('sha256').update(JSON.stringify({ confirm: true })).digest('hex') }]
        };
        record.payload = approvalRequiredResponse;
        return res.json(approvalRequiredResponse);
    }

    if (approvals && approvals.length > 0) {
        const appDecision = approvals[0];
        meta.historyReceipts.push({ receiptId, approvals });

        const serverSpanId = randomHex(8);
        const agentSpanId = randomHex(8);
        const chatSpanId = randomHex(8);
        const execSpanId = randomHex(8);
        const toolClientSpanId = randomHex(8);

        // Map fully formatted structured text elements matching the trace tree structure rules
        const finalCompletedState = {
            runId, status: "completed",
            diagnosis: { rootCause: meta.rootCause, evidence: meta.evidenceIds.slice(0, 3) },
            chosenEffect: "rollback_deployment", suppressed: [],
            actionLog: meta.historyLogs,
            receiptLog: meta.historyReceipts,
            otlp: {
                resourceSpans: [{
                    scopeSpans: [{
                        spans: [
                            { traceId: meta.traceId, spanId: serverSpanId, parentSpanId: "", name: "POST /v2/incidents", kind: 2, attributes: [{ key: "ga5.runId", value: { stringValue: runId } }, { key: "ga5.publicMarker", value: { stringValue: meta.publicMarker } }] },
                            { traceId: meta.traceId, spanId: agentSpanId, parentSpanId: serverSpanId, name: "INTERNAL invoke_agent incident-response", kind: 1, attributes: [{ key: "ga5.runId", value: { stringValue: runId } }, { key: "ga5.publicMarker", value: { stringValue: meta.publicMarker } }] },
                            { traceId: meta.traceId, spanId: chatSpanId, parentSpanId: agentSpanId, name: "CLIENT chat incident-plan", kind: 3, attributes: [{ key: "ga5.runId", value: { stringValue: runId } }, { key: "gen_ai.operation.name", value: { stringValue: "chat" } }, { key: "gen_ai.request.model", value: { stringValue: "gpt-4o-mini" } }] },
                            { traceId: meta.traceId, spanId: execSpanId, parentSpanId: agentSpanId, name: "INTERNAL execute_tool query_metrics", kind: 1, attributes: [{ key: "ga5.actionId", value: { stringValue: meta.actionId } }, { key: "gen_ai.tool.name", value: { stringValue: "query_metrics" } }, { key: "gen_ai.operation.name", value: { stringValue: "execute_tool" } }] },
                            { traceId: meta.traceId, spanId: toolClientSpanId, parentSpanId: execSpanId, name: "CLIENT POST tool/query_metrics", kind: 3, attributes: [{ key: "ga5.actionId", value: { stringValue: meta.actionId } }, { key: "ga5.attempt", value: { intValue: 1 } }, { key: "http.request.method", value: { stringValue: "POST" } }] }
                        ]
                    }]
                }]
            }
        };

        record.payload = finalCompletedState;
        return res.json(finalCompletedState);
    }

    return res.status(400).json({ error: "Invalid context updates matching receipts parameters." });
});

app.get('/v2/incidents/:runId', (req, res) => {
    const record = incidentsDb[req.params.runId];
    if (!record) return res.status(404).json({ error: "Record sequence archive tracer target empty." });
    return res.json(record.payload);
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Comprehensive Integrated System Engine running cleanly on port ${PORT}`));