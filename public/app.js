// The page's approval policy. These rules decide what the visitor is asked; the server (lib/tools.mjs) repeats the
// decisions that matter, since a script on the page could skip anything that only happens here.
const chat = document.querySelector('aiconnect-chat');

chat.approval = {
  mode: 'ask',
  factor: 'code',
  timeoutMs: 5 * 60_000,
  rules: [
    { tool: 'delete_bucket', effect: 'deny' },
    { tool: 'rotate_access_key', effect: 'verify' },
    { tool: 'stop_instance', effect: 'ask' },
  ],
  // Sends the call and the authenticator code to the server, which checks the code and answers with a one-time
  // token bound to this tool, these arguments, this visitor and a five minute expiry.
  async verifyAction({ call, code, signal }) {
    const response = await fetch('/api/verify', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ call: { name: call.name, arguments: call.arguments }, code }),
      signal,
    });
    const body = await response.json();
    if (!response.ok) throw new Error(body.error);
    return body.token;
  },
};
