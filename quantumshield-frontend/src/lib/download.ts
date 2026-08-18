// Authenticated downloads can't just be a plain <a href="/api/..."> link --
// the browser wouldn't attach the Bearer token to that navigation. So the
// file is fetched via the normal authenticated `api` client as a blob,
// then this creates a throwaway object URL and clicks a hidden link to
// trigger the browser's native "Save As" behaviour.
export function triggerBlobDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  document.body.removeChild(link)
  URL.revokeObjectURL(url)
}
