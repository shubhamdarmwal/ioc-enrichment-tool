// notFound.js - any address we don't serve gets a JSON 404, not an HTML page.

export function notFound(req, res) {
  res.status(404).json({ error: { code: 'NOT_FOUND', message: 'No such endpoint.' } });
}
