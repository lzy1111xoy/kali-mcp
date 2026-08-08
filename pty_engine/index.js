#!/usr/bin/env node
import * as pty from 'node-pty';
import { createInterface } from 'readline';

const sessions = new Map();
const MAX_BUFFER_SIZE = 10000;

function log(...args) {
    console.error('[PTY]', ...args);
}

function spawnPTY(params) {
    const { session_id, shell, cwd, rows, cols, env } = params;
    if (sessions.has(session_id)) {
        throw new Error(`Session ${session_id} already exists`);
    }
    log(`Spawning session ${session_id}: ${shell} in ${cwd}`);
    const ptyProcess = pty.spawn(shell, [], {
        name: 'xterm-256color',
        cols: cols || 120,
        rows: rows || 80,
        cwd: cwd || '/root',
        env: { ...process.env, ...env, TERM: 'xterm-256color' }
    });
    const session = {
        id: session_id,
        process: ptyProcess,
        outputBuffer: [],
        maxBufferSize: MAX_BUFFER_SIZE,
        lastActivity: Date.now()
    };
    ptyProcess.onData((data) => {
        session.lastActivity = Date.now();
        session.outputBuffer.push(data);
        if (session.outputBuffer.length > session.maxBufferSize) {
            session.outputBuffer.splice(0, session.outputBuffer.length - session.maxBufferSize);
        }
        const message = JSON.stringify({
            jsonrpc: '2.0',
            method: 'pty.output',
            params: {
                session_id: session_id,
                data: Buffer.from(data, 'utf-8').toString('base64')
            }
        });
        console.log(message);
    });
    ptyProcess.onExit(({ exitCode, signal }) => {
        log(`Session ${session_id} exited with code ${exitCode}, signal ${signal}`);
        const exitMsg = JSON.stringify({
            jsonrpc: '2.0',
            method: 'pty.exit',
            params: { session_id, exit_code: exitCode, signal }
        });
        console.log(exitMsg);
        sessions.delete(session_id);
    });
    sessions.set(session_id, session);
    return { pid: ptyProcess.pid, success: true };
}

function sendLine(session_id, line) {
    const session = sessions.get(session_id);
    if (!session) throw new Error(`Session ${session_id} not found`);
    session.process.write(line + '\r');
    session.lastActivity = Date.now();
}

function sendInput(session_id, text) {
    const session = sessions.get(session_id);
    if (!session) throw new Error(`Session ${session_id} not found`);
    session.process.write(text);
    session.lastActivity = Date.now();
}

function sendControl(session_id, key) {
    const session = sessions.get(session_id);
    if (!session) throw new Error(`Session ${session_id} not found`);
    const map = {
        'c': '\x03', 'd': '\x04', 'z': '\x1A',
        'up': '\x1B[A', 'down': '\x1B[B', 'right': '\x1B[C', 'left': '\x1B[D',
        'tab': '\t', 'esc': '\x1B', 'enter': '\r', 'backspace': '\x7F'
    };
    const code = map[key];
    if (!code) throw new Error(`Unknown control key: ${key}`);
    session.process.write(code);
    session.lastActivity = Date.now();
}

function resizeSession(session_id, rows, cols) {
    const session = sessions.get(session_id);
    if (!session) throw new Error(`Session ${session_id} not found`);
    session.process.resize(cols, rows);
    session.lastActivity = Date.now();
}

function getScreen(session_id) {
    const session = sessions.get(session_id);
    if (!session) throw new Error(`Session ${session_id} not found`);
    const buffer = session.outputBuffer.join('');
    const lines = buffer.split('\n');
    const rows = Math.min(lines.length, 80);
    const cols = Math.max(...lines.map(l => l.length), 80);
    return {
        content: buffer.slice(-20000),
        cursor_row: 0,
        cursor_col: 0,
        rows: rows,
        cols: cols
    };
}

function closeSession(session_id) {
    const session = sessions.get(session_id);
    if (!session) throw new Error(`Session ${session_id} not found`);
    log(`Closing session ${session_id}`);
    session.process.kill();
    sessions.delete(session_id);
}

function handleMessage(message) {
    const { id, method, params } = message;
    let result = null, error = null;
    try {
        switch (method) {
            case 'pty.spawn': result = spawnPTY(params); break;
            case 'pty.send_line': sendLine(params.session_id, params.line); result = { success: true }; break;
            case 'pty.send_input': sendInput(params.session_id, params.text); result = { success: true }; break;
            case 'pty.send_control': sendControl(params.session_id, params.key); result = { success: true }; break;
            case 'pty.resize': resizeSession(params.session_id, params.rows, params.cols); result = { success: true }; break;
            case 'pty.get_screen': result = getScreen(params.session_id); break;
            case 'pty.close': closeSession(params.session_id); result = { success: true }; break;
            default: error = `Unknown method: ${method}`;
        }
    } catch (e) {
        error = e.message || String(e);
    }
    const response = { jsonrpc: '2.0', id, ...(error ? { error: { code: -32000, message: error } } : { result }) };
    console.log(JSON.stringify(response));
}

// 启动就绪
console.log(JSON.stringify({ jsonrpc: '2.0', method: 'pty.ready', params: { status: 'online', pid: process.pid } }));
log(`PTY Engine started (PID: ${process.pid})`);

const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: false });
rl.on('line', (line) => {
    if (!line.trim()) return;
    try {
        const message = JSON.parse(line);
        handleMessage(message);
    } catch (e) {
        log(`Invalid JSON: ${line.substring(0,200)}`, e.message);
    }
});

process.on('SIGTERM', () => {
    log('SIGTERM received, closing all sessions...');
    for (const [id, session] of sessions) {
        try { session.process.kill(); } catch (e) {}
    }
    sessions.clear();
    process.exit(0);
});