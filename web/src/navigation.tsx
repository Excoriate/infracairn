import { createContext, useCallback, useContext, useEffect, useState } from "react"
import type { AnchorHTMLAttributes, ReactNode } from "react"

type CatalogReturn = { url: string; scroll: number; result?: string }
type Position = { scroll?: number; result?: string; catalog?: CatalogReturn }
type Location = { path: string; query: URLSearchParams; position: Position }
interface Routing {
  location: Location
  navigate: (href: string, options?: { replace?: boolean; stay?: boolean; result?: string; catalogBack?: boolean }) => void
}

const Router = createContext<Routing | undefined>(undefined)

function locate(): Location {
  return { path: window.location.pathname, query: new URLSearchParams(window.location.search), position: window.history.state ?? {} }
}

export function Navigation({ children }: { children: ReactNode }) {
  const [location, setLocation] = useState(locate)
  useEffect(() => {
    const restore = () => setLocation(locate())
    const prior = window.history.scrollRestoration
    window.history.scrollRestoration = "manual"
    window.addEventListener("popstate", restore)
    return () => {
      window.history.scrollRestoration = prior
      window.removeEventListener("popstate", restore)
    }
  }, [])

  const navigate: Routing["navigate"] = useCallback((href, options) => {
    const url = new URL(href, window.location.origin)
    if (url.origin !== window.location.origin) return
    const previous = locate()
    const previousURL = `${previous.path}${window.location.search}`
    const target = `${url.pathname}${url.search}`
    const fromCatalog = previous.path === "/" && url.pathname.startsWith("/releases/")
    const catalog = fromCatalog
      ? { url: previousURL, scroll: window.scrollY, result: options?.result }
      : previous.position.catalog
    const returning = Boolean(options?.catalogBack && catalog?.url === target)
    if (options?.replace) {
      window.history.replaceState(previous.position, "", url)
    } else {
      window.history.replaceState({ ...previous.position, scroll: window.scrollY, result: options?.result }, "")
      window.history.pushState(returning ? { scroll: catalog?.scroll, result: catalog?.result } : url.pathname !== "/" ? { catalog } : {}, "", url)
    }
    setLocation(locate())
    if (!options?.stay && !returning) window.scrollTo(0, 0)
  }, [])

  return <Router.Provider value={{ location, navigate }}>{children}</Router.Provider>
}

export function useNavigation(): Routing {
  const routing = useContext(Router)
  if (!routing) throw new Error("Navigation provider is missing.")
  return routing
}

interface LinkProps extends AnchorHTMLAttributes<HTMLAnchorElement> {
  href: string
  stay?: boolean
  result?: string
  catalogBack?: boolean
}

export function Link({ href, onClick, stay, result, catalogBack, children, ...rest }: LinkProps) {
  const { navigate } = useNavigation()
  return (
    <a {...rest} href={href} onClick={(event) => {
      onClick?.(event)
      if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || rest.target) return
      event.preventDefault()
      navigate(href, { stay, result, catalogBack })
    }}>{children}</a>
  )
}
