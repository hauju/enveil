// Small JSON helpers for ferriskey-bootstrap.sh; Bun is already required for CSS.
import { readFileSync } from 'node:fs';
const [operation, argument] = process.argv.slice(2);
try {
  if (operation === 'urlencode') {
    console.log(encodeURIComponent(argument).replace(/[!'()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase()));
  } else {
    const data = JSON.parse(readFileSync(0, 'utf8'));
    let result;
    switch (operation) {
      case 'field':
        result = argument.split('.').reduce((value, key) => value?.[key], data);
        if (result === undefined) throw new Error('Missing expected response field');
        break;
      case 'code': result = new URL(data.url || '/', 'http://localhost').searchParams.get('code') || ''; break;
      case 'client': {
        const client = data.data.find(c => c.client_id === argument);
        result = client ? JSON.stringify(client) : '';
        break;
      }
      case 'role': result = (data.data ?? data).find(r => r.name === argument)?.id ?? ''; break;
      case 'user': result = data.data.find(u => u.username === argument)?.id ?? ''; break;
      default: throw new Error('Unknown JSON helper operation');
    }
    console.log(result);
  }
} catch (error) {
  console.error(`FerrisKey response parsing failed: ${error.message}`);
  process.exitCode = 1;
}
