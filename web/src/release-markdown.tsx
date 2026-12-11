import Markdown, { defaultUrlTransform } from "react-markdown"
import remarkGfm from "remark-gfm"
import { safeLink } from "./model"
import { Link } from "./navigation"

export function ReleaseMarkdown({ content, label, overviewTitle, archiveLink }: {
  content: string; label: string; overviewTitle?: string; archiveLink?: (href: string) => string | undefined
}) {
  return <div className="readme">
    <Markdown
      remarkPlugins={[remarkGfm]}
      skipHtml
      urlTransform={defaultUrlTransform}
      components={{
        img: ({ src, alt }) => {
          const href = safeLink(src)
          return href ? <a href={href} target="_blank" rel="noreferrer">{alt || "Open linked image"}</a> : <span>{alt}</span>
        },
        ...(archiveLink && { a: ({ href, children }) => {
          const external = safeLink(href)
          if (external) return <a href={external} target="_blank" rel="noreferrer">{children}</a>
          const local = href && archiveLink(href)
          return local ? <Link href={local} stay>{children}</Link> : <span>{children}</span>
        } }),
        pre: ({ children }) => <div className="readme-scroll" role="region" aria-label={`${label} code`} tabIndex={0}><pre>{children}</pre></div>,
        table: ({ children }) => <div className="readme-scroll" role="region" aria-label={`${label} table`} tabIndex={0}><table>{children}</table></div>,
        h1: ({ children }) => typeof children === "string" && children.trim() === overviewTitle ? null : overviewTitle ? <h3>{children}</h3> : <h4>{children}</h4>,
        h2: ({ children }) => overviewTitle ? <h3>{children}</h3> : <h4>{children}</h4>,
        h3: ({ children }) => overviewTitle ? <h4>{children}</h4> : <h5>{children}</h5>,
      }}
    >{content}</Markdown>
  </div>
}
