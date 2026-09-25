

export interface ScanProfile {
  id: string;
  
  summary: string;
  
  args: string[];
  
  timeoutSeconds: number;
}

export interface ScannerTool {
  id: string;
  
  binary: string;
  summary: string;
  profiles: ScanProfile[];
}

export const SCANNERS: ScannerTool[] = [
  {
    id: "nmap",
    binary: "nmap",
    summary: "Which ports are open, and what is answering on them.",
    profiles: [
      {
        id: "discover",
        summary: "Is the host up? No ports touched.",
        
        
        args: ["-sn", "-oX", "-", "TARGET"],
        timeoutSeconds: 60,
      },
      {
        id: "quick",
        summary: "The 100 most common ports, with service versions.",
        
        
        
        args: ["-sT", "-sV", "--top-ports", "100", "-T4", "-oX", "-", "TARGET"],
        timeoutSeconds: 300,
      },
      {
        id: "full",
        summary: "All 65535 TCP ports. Slow, and thorough.",
        args: ["-sT", "-sV", "-p-", "-T4", "-oX", "-", "TARGET"],
        timeoutSeconds: 1800,
      },
    ],
  },
  {
    id: "nikto",
    binary: "nikto",
    summary: "Known problems in a web server's configuration and content.",
    profiles: [
      {
        id: "web",
        summary: "Default web server checks over HTTP.",
        
        
        args: ["-h", "TARGET", "-Tuning", "123bde", "-nointeractive", "-ask", "no"],
        timeoutSeconds: 900,
      },
    ],
  },
];

export function findProfile(
  toolId: string,
  profileId: string,
): { tool: ScannerTool; profile: ScanProfile } | null {
  const tool = SCANNERS.find((t) => t.id === toolId);
  if (!tool) return null;
  const profile = tool.profiles.find((p) => p.id === profileId);
  if (!profile) return null;
  return { tool, profile };
}


export function argvFor(profile: ScanProfile, target: string): string[] {
  return profile.args.map((a) => (a === "TARGET" ? target : a));
}


export function everyPermittedCommand(): string[] {
  return SCANNERS.flatMap((tool) =>
    tool.profiles.map((p) => `${tool.binary} ${argvFor(p, "<target>").join(" ")}`),
  );
}
