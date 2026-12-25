// ErrorBanner.jsx - shows an ApiError. The message is written by our server
// or by api/client.js, never raw upstream text. (The server's rate-limit
// message already says "Try again in N seconds".)

export function ErrorBanner({ error }) {
  if (!error) return null;
  return (
    <div className="error-banner" role="alert">
      {error.message}
    </div>
  );
}
