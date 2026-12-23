import { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, post } from "../api";
import { pageTitle } from "../brand";
import { Wordmark } from "./Logo";
import { useApp } from "../context";
import type { AboutInfo } from "../types";

const TITLES: [RegExp, string][] = [
  [/^\/$/, "Dashboard"], [/^\/sources/, "Sending sources"], [/^\/recommendations/, "Recommendations"],
  [/^\/dns/, "DNS check"], [/^\/records/, "Records"], [/^\/reports\/./, "Report"], [/^\/reports/, "Reports"],
  [/^\/ips\//, "IP address"], [/^\/forensic\/./, "Failure report"], [/^\/forensic/, "Failure reports"],
  [/^\/processing/, "Mail processing"], [/^\/settings/, "Settings"], [/^\/users/, "Users & audit"],
];

export function Layout() {
  const { me, isAdmin, domains, domain, setDomain } = useApp();
  const [open, setOpen] = useState(false);
  const loc = useLocation();
  // Admins only: a quiet notice when a newer release exists. No update button: installing is done on the host.
  const about = useQuery({ queryKey: ["about"], queryFn: () => api<AboutInfo>("/api/about"), enabled: isAdmin,
                           staleTime: 30 * 60_000, retry: false });
  useEffect(() => {
    const hit = TITLES.find(([re]) => re.test(loc.pathname));
    document.title = pageTitle(hit?.[1]);
  }, [loc.pathname]);

  const logout = async () => {
    const r = await post<{ redirect: string }>("/auth/logout");
    window.location.assign(r.redirect);
  };

  const link = (to: string, label: string) => (
    <NavLink to={to} onClick={() => setOpen(false)} className={({ isActive }) => (isActive ? "active" : "")}>{label}</NavLink>
  );

  return (
    <div className="shell">
      <aside className={`sidebar ${open ? "open" : ""}`} aria-label="Main navigation">
        <div className="brand"><Wordmark size={30} tagline /></div>
        <nav className="nav">
          {link("/", "Dashboard")}
          {link("/sources", "Sending sources")}
          {link("/recommendations", "Recommendations")}
          {link("/dns", "DNS check")}
          <div className="nav-section">Explore</div>
          {link("/records", "Records")}
          {link("/reports", "Reports")}
          {isAdmin && link("/forensic", "Failure reports (RUF)")}
          <div className="nav-section">Operations</div>
          {link("/processing", "Mail processing")}
          {isAdmin && link("/settings", "Settings")}
          {isAdmin && link("/users", "Users & audit")}
        </nav>
        {isAdmin && about.data?.available && (
          <NavLink to="/settings#about" className="update-notice" onClick={() => setOpen(false)}>
            <strong>{about.data.product} {about.data.latest} available</strong>
            <span className="mono">{about.data.update_command}</span>
          </NavLink>
        )}
        <div className="sidebar-foot">
          <div title={me.email ?? ""}><strong>{me.name}</strong></div>
          <div>{me.role === "admin" ? "Administrator" : "Viewer"}{me.is_local ? " · local account" : ""}</div>
          <button className="btn btn-ghost" style={{ padding: "6px 0" }} onClick={logout}>Sign out</button>
        </div>
      </aside>
      <div className="main">
        <header className="topbar">
          <button className="btn menu-toggle" onClick={() => setOpen(!open)} aria-label="Menu">☰</button>
          <label className="row" htmlFor="domain-select">
            <span className="muted">Domain</span>
            <select id="domain-select" value={domain ?? ""} onChange={(e) => setDomain(e.target.value)} disabled={!domains.length}>
              {!domains.length && <option value="">No domains yet</option>}
              {domains.map((d) => <option key={d.name} value={d.name}>{d.name}{d.parked ? " (parked)" : ""}</option>)}
            </select>
          </label>
          <span className="spacer" />
        </header>
        <main className="content" key={loc.pathname}>
          <Outlet />
        </main>
        <footer className="footer">
          IP data by <a href="https://db-ip.com" target="_blank" rel="noreferrer">DB-IP</a> (CC BY 4.0).
        </footer>
      </div>
    </div>
  );
}
