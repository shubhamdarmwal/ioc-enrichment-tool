// Loading.jsx - the logo's eye, looking left and right while you wait.
// The movement is only CSS (global.css), and is off for people who turned
// animations off on their computer.

import { Eye } from './Eye.jsx';

export function Loading({ text }) {
  return (
    <div className="card loading" role="status">
      <Eye />
      <div>{text}</div>
    </div>
  );
}
