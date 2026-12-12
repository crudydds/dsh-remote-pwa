/**
 * Tiny DOM helpers.
 *
 * All text goes through `textContent`/`createElement`: the pages never build HTML
 * from strings, which keeps user- and server-supplied values out of the parser
 * (and satisfies the strict CSP).
 */

const originalButtonLabels = new WeakMap<HTMLButtonElement, string>()

export function byId<T extends HTMLElement = HTMLElement>(id: string): T {
  const element = document.getElementById(id)
  if (element === null) throw new Error(`页面缺少元素 #${id}`)
  return element as T
}

export function optionalById(id: string): HTMLElement | null {
  return document.getElementById(id)
}

export function setHidden(element: HTMLElement, hidden: boolean): void {
  element.hidden = hidden
}

export function setText(element: HTMLElement, text: string): void {
  element.textContent = text
}

export function clearChildren(element: HTMLElement): void {
  while (element.firstChild !== null) element.removeChild(element.firstChild)
}

export interface ElementOptions {
  readonly className?: string
  readonly text?: string
}

export function createElement<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  options: ElementOptions = {},
): HTMLElementTagNameMap[K] {
  const element = document.createElement(tag)
  if (options.className !== undefined) element.className = options.className
  if (options.text !== undefined) element.textContent = options.text
  return element
}

export function createLink(text: string, href: string, className?: string): HTMLAnchorElement {
  const link = createElement('a', { text })
  link.href = href
  if (className !== undefined) link.className = className
  return link
}

export function createButton(text: string, className?: string): HTMLButtonElement {
  const button = createElement('button', { text })
  button.type = 'button'
  if (className !== undefined) button.className = className
  return button
}

export function showBanner(message: string, kind: 'error' | 'info' | 'success' = 'error'): void {
  const banner = optionalById('banner')
  if (banner === null) return
  banner.className = `banner banner-${kind}`
  banner.textContent = message
  banner.hidden = false
}

export function clearBanner(): void {
  const banner = optionalById('banner')
  if (banner === null) return
  banner.textContent = ''
  banner.hidden = true
}

/** Disable a button while a request is in flight; restores its original label. */
export function setBusy(button: HTMLButtonElement, busy: boolean, busyText = '处理中…'): void {
  if (busy) {
    if (!originalButtonLabels.has(button)) originalButtonLabels.set(button, button.textContent ?? '')
    button.disabled = true
    button.textContent = busyText
    return
  }
  button.disabled = false
  const original = originalButtonLabels.get(button)
  if (original !== undefined) button.textContent = original
}

/** Show exactly one of the given view sections. */
export function showOnly(views: readonly HTMLElement[], visible: HTMLElement): void {
  for (const view of views) view.hidden = view !== visible
}
