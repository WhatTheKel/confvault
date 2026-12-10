/**
 * Copy text to the clipboard. `navigator.clipboard` exists only on secure
 * pages (HTTPS or localhost); on plain HTTP fall back to a hidden textarea
 * and the older copy command, which browsers still allow on a click.
 */
export async function copyText(text: string): Promise<void> {
  if (window.isSecureContext && navigator.clipboard) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const area = document.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.appendChild(area);
  area.select();
  try {
    if (!document.execCommand("copy")) throw new Error("The browser blocked copying; select the text and copy it by hand.");
  } finally {
    area.remove();
  }
}
