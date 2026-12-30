import api from '../api/client';

/**
 * Saves what `path` answers as a file. It is fetched rather than linked,
 * because the request needs the access token.
 */
export async function download(path: string, filename: string) {
  const { data } = await api.get(path, { responseType: 'blob' });
  const url = URL.createObjectURL(data);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
