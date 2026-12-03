import { Link, useRouterState } from "@tanstack/react-router";
import {
  Activity,
  Bell,
  FileText,
  FlaskConical,
  GaugeCircle,
  LayoutDashboard,
  Network,
  PlugZap,
  Radar,
  Router,
  Server,
  ShieldCheck,
  Waypoints,
  Workflow,
} from "lucide-react";

import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar";
import { useMode } from "@/lib/mode-context";

type NavItem = { title: string; url: string; icon: typeof Activity; exact?: boolean };

const groups: { label: string; items: NavItem[] }[] = [
  {
    label: "Monitor",
    items: [
      { title: "Dashboard", url: "/", icon: LayoutDashboard, exact: true },
      { title: "Live Traffic", url: "/traffic", icon: Activity },
      { title: "Security Alerts", url: "/alerts", icon: Bell },
    ],
  },
  {
    label: "Detection modules",
    items: [
      { title: "All modules", url: "/detection", icon: Radar, exact: true },
      { title: "MAC Flooding", url: "/detection/mac-flooding", icon: Network },
      { title: "ARP Spoofing", url: "/detection/arp-spoofing", icon: Waypoints },
      { title: "Rogue DHCP", url: "/detection/rogue-dhcp", icon: Server },
      { title: "STP Manipulation", url: "/detection/stp-manipulation", icon: Workflow },
    ],
  },
  {
    label: "Response",
    items: [{ title: "Mitigation Center", url: "/mitigation", icon: ShieldCheck }],
  },
  {
    label: "Research",
    items: [
      { title: "Experiment Lab", url: "/experiments", icon: FlaskConical },
      { title: "Performance", url: "/performance", icon: GaugeCircle },
      { title: "Reports", url: "/reports", icon: FileText },
    ],
  },
  {
    label: "System",
    items: [{ title: "Backend Connection", url: "/connection", icon: PlugZap }],
  },
];

export function AppSidebar() {
  const { state, isMobile, setOpenMobile } = useSidebar();
  const collapsed = state === "collapsed" && !isMobile;
  const { mode } = useMode();
  const path = useRouterState({ select: (r) => r.location.pathname });
  const isActive = (i: NavItem) => (i.exact ? path === i.url || path === `${i.url}/` : path === i.url || path.startsWith(`${i.url}/`));

  return (
    <Sidebar collapsible="icon">
      <SidebarHeader className="border-b border-sidebar-border">
        <Link to="/" className="flex items-center gap-2.5 px-1 py-1.5" onClick={() => setOpenMobile(false)}>
          <div className="flex size-8 shrink-0 items-center justify-center rounded-md border border-primary/40 bg-primary/10 text-primary">
            <Router className="size-4" />
          </div>
          {!collapsed && (
            <div className="min-w-0 leading-tight">
              <p className="truncate text-sm font-semibold text-sidebar-accent-foreground">LayerGuard</p>
              <p className="truncate text-[11px] text-muted-foreground">LAN Security Monitoring</p>
            </div>
          )}
        </Link>
      </SidebarHeader>
      <SidebarContent>
        {groups.map((g) => (
          <SidebarGroup key={g.label}>
            <SidebarGroupLabel className="text-[10px] uppercase tracking-[0.14em]">{g.label}</SidebarGroupLabel>
            <SidebarGroupContent>
              <SidebarMenu>
                {g.items.map((item) => (
                  <SidebarMenuItem key={item.url}>
                    <SidebarMenuButton asChild isActive={isActive(item)} tooltip={item.title}>
                      <Link to={item.url} onClick={() => setOpenMobile(false)}>
                        <item.icon className="size-4" />
                        <span>{item.title}</span>
                      </Link>
                    </SidebarMenuButton>
                  </SidebarMenuItem>
                ))}
              </SidebarMenu>
            </SidebarGroupContent>
          </SidebarGroup>
        ))}
      </SidebarContent>
      <SidebarFooter className="border-t border-sidebar-border">
        {!collapsed && (
          <p className="px-2 py-1 text-[11px] leading-snug text-muted-foreground">
            M.Tech project · Layer 2 attack detection &amp; mitigation
            <br />
            {mode === "demo" ? "Showing DEMO DATA" : "Live Mode"}
          </p>
        )}
      </SidebarFooter>
    </Sidebar>
  );
}
