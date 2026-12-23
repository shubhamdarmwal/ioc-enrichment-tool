// errorHandler.js - the last stop for any error. Express 5 also sends errors
// thrown inside async routes here.
//
// SECURITY: the client only ever gets a short message we wrote. Stack traces
// and raw error text can reveal file paths, library versions or request
// details (even an API key), so they are never sent.

// Express knows this is an error handler because it takes 4 arguments.
// eslint-disable-next-line no-unused-vars
export function errorHandler(err, req, res, next) {
  // Errors from express.json(): the client sent something wrong -> 4xx.
  if (err?.type === 'entity.parse.failed') {
    return res.status(400).json({ error: { code: 'INVALID_JSON', message: 'The request body is not valid JSON.' } });
  }
  if (err?.type === 'entity.too.large') {
    return res.status(413).json({ error: { code: 'BODY_TOO_LARGE', message: 'The request body is too large.' } });
  }
  if (err?.type === 'encoding.unsupported' || err?.type === 'charset.unsupported') {
    return res.status(415).json({ error: { code: 'UNSUPPORTED_ENCODING', message: 'Send the body as UTF-8 JSON.' } });
  }

  // Anything else is a bug in our code. Log the message (never the whole
  // object, which may hold request data) and answer generically.
  console.error(`Unhandled error: ${err?.message ?? err}`);
  return res.status(500).json({ error: { code: 'INTERNAL_ERROR', message: 'Something went wrong on our side.' } });
}
