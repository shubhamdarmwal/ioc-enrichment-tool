// security.js - security headers on every response, via helmet.
//
// helmet's defaults already give a strict Content-Security-Policy, nosniff,
// no referrer, and more. We tighten two things and loosen one:
//  - frame-ancestors 'none' and X-Frame-Options DENY: no site may put our
//    pages in a frame (stops clickjacking).
//  - HSTS and upgrade-insecure-requests only in production. On
//    http://localhost they would make browsers try https and break.

import helmet from 'helmet';

/**
 * @param {object} [options]
 * @param {boolean} [options.production]  defaults to NODE_ENV === 'production'
 */
export function securityHeaders({ production = process.env.NODE_ENV === 'production' } = {}) {
  return helmet({
    contentSecurityPolicy: {
      directives: {
        'frame-ancestors': ["'none'"],
        'upgrade-insecure-requests': production ? [] : null,
      },
    },
    frameguard: { action: 'deny' },
    strictTransportSecurity: production ? { maxAge: 15552000, includeSubDomains: true } : false,
  });
}
