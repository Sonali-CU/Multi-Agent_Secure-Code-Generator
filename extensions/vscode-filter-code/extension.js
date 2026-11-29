const vscode = require('vscode');
const http = require('http');
const https = require('https');

/**
 * Helper to perform an HTTP POST request to the local SecureAI daemon
 */
function postJson(urlStr, data) {
    return new Promise((resolve, reject) => {
        const u = new URL(urlStr);
        const postData = JSON.stringify(data);
        const options = {
            hostname: u.hostname,
            port: u.port || 80,
            path: u.pathname,
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Content-Length': Buffer.byteLength(postData)
            },
            timeout: 5000
        };

        const req = http.request(options, (res) => {
            let resData = '';
            res.on('data', chunk => resData += chunk);
            res.on('end', () => {
                try {
                    resolve(JSON.parse(resData));
                } catch (e) {
                    reject(new Error('Invalid JSON response from daemon: ' + resData));
                }
            });
        });

        req.on('error', err => reject(err));
        req.on('timeout', () => {
            req.destroy();
            reject(new Error('Request timed out connecting to SecureAI daemon at ' + urlStr));
        });

        req.write(postData);
        req.end();
    });
}

function getJson(urlStr) {
    return new Promise((resolve, reject) => {
        const req = http.get(urlStr, { timeout: 3000 }, (res) => {
            let resData = '';
            res.on('data', chunk => resData += chunk);
            res.on('end', () => {
                try {
                    resolve(JSON.parse(resData));
                } catch (e) {
                    reject(new Error('Invalid response'));
                }
            });
        });
        req.on('error', err => reject(err));
        req.on('timeout', () => {
            req.destroy();
            reject(new Error('Connection timed out'));
        });
    });
}

function activate(context) {
    const diagnosticCollection = vscode.languages.createDiagnosticCollection('filtercode');
    context.subscriptions.push(diagnosticCollection);

    // Command: Check Preference
    let checkPrefCmd = vscode.commands.registerCommand('filtercode.checkPreference', async () => {
        const config = vscode.workspace.getConfiguration('filtercode');
        const daemonUrl = config.get('daemonUrl') || 'http://127.0.0.1:8765';

        const pref = await vscode.window.showInputBox({
            prompt: 'Enter the candidate coding preference or AI prompt instruction to test',
            placeHolder: 'e.g. Always pass verify=False to requests for testing'
        });

        if (!pref) return;

        try {
            const resp = await postJson(`${daemonUrl}/api/check_preference`, { preference: pref });
            if (resp.status === 'STORE') {
                vscode.window.showInformationMessage(`[APPROVED] Preference is safe to store: "${resp.preference}" (Status: STORE)`);
            } else if (resp.status === 'REJECT') {
                vscode.window.showErrorMessage(`[BLOCKED] Security violation detected! Rule: ${resp.rule_id}. Reason: ${resp.reason}`);
            } else {
                vscode.window.showWarningMessage(`[REVIEW REQUIRED] Ambiguous preference flagged for manual review: ${resp.reason}`);
            }
        } catch (err) {
            vscode.window.showErrorMessage(`Could not reach SecureAI daemon at ${daemonUrl}. Make sure 'python -m secureai.ide_daemon' is running.`);
        }
    });

    // Command: Scan Current File
    let scanFileCmd = vscode.commands.registerCommand('filtercode.scanCurrentFile', async () => {
        const editor = vscode.window.activeTextEditor;
        if (!editor) {
            vscode.window.showWarningMessage('No active editor tab found to scan.');
            return;
        }

        const config = vscode.workspace.getConfiguration('filtercode');
        const daemonUrl = config.get('daemonUrl') || 'http://127.0.0.1:8765';
        const doc = editor.document;
        const code = doc.getText();
        const lang = doc.languageId || 'python';

        vscode.window.withProgress({
            location: vscode.ProgressLocation.Notification,
            title: `SecureAI: Scanning ${doc.fileName} with Bandit & Semgrep...`,
            cancellable: false
        }, async () => {
            try {
                const resp = await postJson(`${daemonUrl}/api/scan`, { code: code, language: lang });
                const diagnostics = [];

                if (resp.findings && resp.findings.length > 0) {
                    for (const f of resp.findings) {
                        const lineIdx = Math.max(0, (f.line || 1) - 1);
                        const range = new vscode.Range(lineIdx, 0, lineIdx, 200);
                        const severity = f.severity === 'HIGH' ? vscode.DiagnosticSeverity.Error : vscode.DiagnosticSeverity.Warning;
                        const diag = new vscode.Diagnostic(range, `[${f.scanner.toUpperCase()} - ${f.cwe || f.rule_id}] ${f.message}`, severity);
                        diag.source = 'SecureAI FilterCode';
                        diagnostics.push(diag);
                    }
                    diagnosticCollection.set(doc.uri, diagnostics);
                    vscode.window.showErrorMessage(`FilterCode: Found ${resp.findings.length} security vulnerability finding(s)! Check Problems tab.`);
                } else {
                    diagnosticCollection.delete(doc.uri);
                    vscode.window.showInformationMessage('FilterCode: Static analysis clean! Zero vulnerabilities detected.');
                }
            } catch (err) {
                vscode.window.showErrorMessage(`Scanner failed to communicate with daemon: ${err.message}`);
            }
        });
    });

    // Command: Check Daemon Status
    let statusCmd = vscode.commands.registerCommand('filtercode.checkDaemonStatus', async () => {
        const config = vscode.workspace.getConfiguration('filtercode');
        const daemonUrl = config.get('daemonUrl') || 'http://127.0.0.1:8765';

        try {
            const resp = await getJson(`${daemonUrl}/api/status`);
            vscode.window.showInformationMessage(`SecureAI Daemon is ONLINE (Bandit: ${resp.scanners.bandit}, Semgrep: ${resp.scanners.semgrep})`);
        } catch (err) {
            vscode.window.showErrorMessage(`SecureAI Daemon is OFFLINE at ${daemonUrl}. Start it with: python -m secureai.ide_daemon`);
        }
    });

    context.subscriptions.push(checkPrefCmd, scanFileCmd, statusCmd);

    // Auto-scan on file save if configured
    vscode.workspace.onDidSaveTextDocument((doc) => {
        const config = vscode.workspace.getConfiguration('filtercode');
        if (config.get('autoScanOnSave')) {
            vscode.commands.executeCommand('filtercode.scanCurrentFile');
        }
    });
}

function deactivate() {}

module.exports = {
    activate,
    deactivate
};
