// Small pixel-art drawings in the style of the login scene. Each X is one pixel,
// painted in the colour of the surrounding text.
const ICONS = {
  star: [
    '.....X.....',
    '....XXX....',
    '....XXX....',
    'XXXXXXXXXXX',
    '.XXXXXXXXX.',
    '..XXXXXXX..',
    '..XXXXXXX..',
    '.XXXX.XXXX.',
    '.XXX...XXX.',
    '.X.......X.',
  ],
  crate: [
    'XXXXXXXXXX',
    'XX......XX',
    'X.X....X.X',
    'X..X..X..X',
    'X...XX...X',
    'X...XX...X',
    'X..X..X..X',
    'X.X....X.X',
    'XX......XX',
    'XXXXXXXXXX',
  ],
  lens: [
    '..XXXX....',
    '.X....X...',
    'X......X..',
    'X......X..',
    'X......X..',
    'X......X..',
    '.X....X...',
    '..XXXXXX..',
    '.......XX.',
    '........XX',
  ],
  signpost: [
    '....XX....',
    'XXXXXXXX..',
    'XXXXXXXXX.',
    'XXXXXXXX..',
    '....XX....',
    '..XXXXXXXX',
    '.XXXXXXXXX',
    '..XXXXXXXX',
    '....XX....',
    '..XXXXXX..',
  ],
  shield: [
    'XXXXXXXXXX',
    'X........X',
    'X...XX...X',
    'X..XXXX..X',
    'X...XX...X',
    'X........X',
    '.X......X.',
    '..X....X..',
    '...X..X...',
    '....XX....',
  ],
  link: [
    'XXXXXX....',
    'X....X....',
    'X....X....',
    'X..XXXXXXX',
    'X..X.X...X',
    'XXXXXX...X',
    '...X.....X',
    '...X.....X',
    '...XXXXXXX',
  ],
  bolt: [
    '.....XXXX.',
    '....XXXX..',
    '...XXXX...',
    '..XXXXXXX.',
    '.XXXXXXX..',
    '....XXX...',
    '...XXX....',
    '...XX.....',
    '..XX......',
    '..X.......',
  ],
  cowboy: [
    '...XXXX...',
    '...XXXX...',
    'XXXXXXXXXX',
    '..XXXXXX..',
    '..X.XX.X..',
    '..XXXXXX..',
    '...XXXX...',
    '.XXXXXXXX.',
    'XXXXXXXXXX',
    'XXXXXXXXXX',
  ],
  posse: [
    '.XX....XX..',
    'XXXX..XXXX.',
    '.XX....XX..',
    'XXXX..XXXX.',
    '.XX....XX..',
    '...........',
    'XXXXXXXXXX.',
    'XXXXXXXXXX.',
  ],
  door: [
    'XXXXX.....',
    'X...X.....',
    'X...X..X..',
    'X...X..XX.',
    'X.X.XXXXXX',
    'X...X..XX.',
    'X...X..X..',
    'X...X.....',
    'XXXXX.....',
  ],
} as const;

export type IconName = keyof typeof ICONS;

export default function PixelIcon({ name, size = 16 }: { name: IconName; size?: number }) {
  const rows = ICONS[name];
  const width = rows[0].length;
  let path = '';
  rows.forEach((row, y) => {
    for (let x = 0; x < row.length; x++) {
      if (row[x] === 'X') path += `M${x} ${y}h1v1h-1z`;
    }
  });
  return (
    <svg
      className="pixel-icon"
      viewBox={`0 0 ${width} ${rows.length}`}
      width={size}
      height={(size * rows.length) / width}
      shapeRendering="crispEdges"
      aria-hidden="true"
    >
      <path d={path} fill="currentColor" />
    </svg>
  );
}
