import { posix } from "node:path";
import type { Project } from "./project";

/** Static navigation leads, not proof of runtime reachability. Every edge stays inside the snapshot. */
export function buildSourceGraph(project: Project) {
  const imports = new Map<string, Set<string>>(), callers = new Map<string, Set<string>>();
  const routes = new Map<string, {method:string;line:number}[]>();
  const link = (path: string, targets: Set<string>, target: string | undefined) => {
    if (!target || target === path) return false;
    targets.add(target);
    const set = callers.get(target) ?? new Set<string>();
    set.add(path);
    callers.set(target, set);
    return true;
  };
  for (const [path, source] of project.files) {
    const targets = new Set<string>();
    const dir = posix.dirname(path);
    for (const m of source.matchAll(/(?:from\s*|require\s*\(\s*|import\s*\(\s*|import\s*)["']([^"']+)["']/g)) {
      const spec = m[1]!;
      const bases = spec.startsWith(".")
        ? [posix.normalize(posix.join(dir, spec))]
        : spec.startsWith("@/")
          ? [spec.slice(2), "src/" + spec.slice(2)]
          : spec.endsWith(".sol")
            ? [posix.normalize(spec), "src/" + posix.normalize(spec)]
            : [];
      for (const base of bases) {
        const target = [base, ...[".ts", ".tsx", ".js", ".jsx", ".sol", "/index.ts", "/index.tsx", "/index.js"].map(s => base + s)].find(p => project.files.has(p));
        if (link(path, targets, target)) break;
      }
    }
    if (path.endsWith(".rs")) {
      const crateRoot = path.includes("/src/") ? path.slice(0, path.indexOf("/src/") + 5) : path.startsWith("src/") ? "src/" : "";
      for (const m of source.matchAll(/\bmod\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*;/g)) {
        const modName = m[1]!;
        const target = [posix.join(dir, `${modName}.rs`), posix.join(dir, modName, "mod.rs")].find(p => project.files.has(p));
        link(path, targets, target);
      }
      for (const m of source.matchAll(/\buse\s+crate::([a-zA-Z0-9_:]+)/g)) {
        const parts = m[1]!.split("::");
        for (let len = parts.length; len >= 1; len--) {
          const rel = parts.slice(0, len).join("/");
          const base = crateRoot ? posix.join(crateRoot, rel) : rel;
          const target = [`${base}.rs`, posix.join(base, "mod.rs")].find(p => project.files.has(p));
          if (link(path, targets, target)) break;
        }
      }
    }
    imports.set(path,targets);
    const entries: {method:string;line:number}[]=[];
    source.split("\n").forEach((line,i)=>{
      const m=line.match(/export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b|export\s+const\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/);
      if(m)entries.push({method:m[1]??m[2]!,line:i+1});
    });
    if(entries.length)routes.set(path,entries);
  }
  return {
    summary:{files:project.files.size,importEdges:[...imports.values()].reduce((n,s)=>n+s.size,0),routeHandlers:[...routes.values()].reduce((n,s)=>n+s.length,0)},
    neighbors(path:string,offset=0){
      if(!project.files.has(path))return {error:"Path is outside the source snapshot."};
      const edges=[...[...(imports.get(path)??[])].map(file=>({kind:"imports",file})),...[...(callers.get(path)??[])].map(file=>({kind:"imported_by",file}))];
      return {path,edges:edges.slice(offset,offset+100),total:edges.length,nextOffset:offset+100<edges.length?offset+100:null,routes:routes.get(path)??[],note:"Static leads; verify guards, callers and reachability in source."};
    },
  };
}
