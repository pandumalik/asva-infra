const fs = require('fs');
const https = require('https');

// What runs in each environment right now, read from the Kubernetes API with the pod's own read-only account.
const ENVIRONMENTS = ['dev', 'sit', 'uat', 'prod'];
const ACCOUNT = '/var/run/secrets/kubernetes.io/serviceaccount';

function deployments(namespace) {
    return new Promise((resolve, reject) => {
        https.get({
            host: 'kubernetes.default.svc', path: `/apis/apps/v1/namespaces/${namespace}/deployments`, timeout: 5000,
            ca: fs.readFileSync(`${ACCOUNT}/ca.crt`),
            headers: { Authorization: `Bearer ${fs.readFileSync(`${ACCOUNT}/token`, 'utf8')}` }, // read each time: the token rotates
        }, (res) => {
            let body = '';
            res.on('data', c => { body += c; }).on('error', reject).on('end', () => {
                if (res.statusCode !== 200) return reject(new Error(`Kubernetes answered ${res.statusCode}`));
                try { resolve(JSON.parse(body).items); } catch (e) { reject(e); }
            });
        }).on('error', reject).on('timeout', function () { this.destroy(new Error('Kubernetes did not answer')); });
    });
}

async function handleEnvironments(req, res) {
    try {
        const list = await Promise.all(ENVIRONMENTS.map(async env => {
            const [d] = await deployments(env);
            return { env, tag: d ? d.spec.template.spec.containers[0].image.split(':').pop() : null, ready: (d?.status.availableReplicas || 0) > 0 };
        }));
        res.writeHead(200);
        res.end(JSON.stringify(list));
    } catch (e) { // on a laptop there is no cluster to ask
        res.writeHead(503);
        res.end(JSON.stringify({ error: e.message }));
    }
}

module.exports = handleEnvironments;
