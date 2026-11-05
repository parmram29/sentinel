
import { useRef, useState } from "react";
import type { LoadedFile } from "../../types";
import type { Editor } from "../04-audit/useEditor";
import { looksBinary, shouldSkipByName } from "../../lib/upload-filters.js";

export function useFileWorkspace(editor: Editor, maxPayload: number) {
  const [files, setFiles] = useState<LoadedFile[]>([]);
  const [activePath, setActivePath] = useState<string | null>(null);
  const [skippedCount, setSkippedCount] = useState(0);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);

  
  const isOversized = (f: LoadedFile) => f.content.length > maxPayload;

  const resetInputs = () => {
    
    if (fileInputRef.current) fileInputRef.current.value = "";
    if (folderInputRef.current) folderInputRef.current.value = "";
  };

  
  const openFile = (path: string, source?: LoadedFile[]) => {
    const file = (source ?? files).find((f) => f.path === path);
    if (!file) return;
    setActivePath(path);
    editor.setInputCode(file.content);
    editor.setAuditResult(file.result ?? null);
    editor.setError(file.error ?? null);
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const uploaded = e.target.files;
    if (!uploaded || uploaded.length === 0) return;

    const loaded: LoadedFile[] = [];
    let skipped = 0;

    for (let i = 0; i < uploaded.length; i++) {
      const file = uploaded[i];
      const path = (file as any).webkitRelativePath || file.name;

      
      if (shouldSkipByName(path, file.name, file.size)) {
        skipped++;
        continue;
      }

      try {
        const content = await file.text();
        
        if (looksBinary(content)) {
          skipped++;
          continue;
        }
        loaded.push({ path, content, size: file.size, status: "pending" });
      } catch {
        skipped++;
      }
    }

    loaded.sort((a, b) => a.path.localeCompare(b.path));

    setFiles((prev) => {
      
      const byPath = new Map(prev.map((f) => [f.path, f]));
      for (const f of loaded) byPath.set(f.path, f);
      return [...byPath.values()].sort((a, b) => a.path.localeCompare(b.path));
    });

    setSkippedCount(skipped);
    if (loaded.length > 0) openFile(loaded[0].path, loaded);
    resetInputs();
  };

  const removeFile = (path: string) => {
    setFiles((prev) => {
      const next = prev.filter((f) => f.path !== path);
      if (activePath === path) {
        if (next.length > 0) openFile(next[0].path, next);
        else {
          setActivePath(null);
          editor.setInputCode("");
          editor.setAuditResult(null);
        }
      }
      return next;
    });
  };

  const clearFiles = () => {
    setFiles([]);
    setActivePath(null);
    setSkippedCount(0);
    resetInputs();
  };

  
  const patchFile = (path: string, patch: Partial<LoadedFile>) =>
    setFiles((prev) =>
      prev.map((f) => (f.path === path ? { ...f, ...patch } : f)),
    );

  return {
    files,
    activePath,
    setActivePath,
    skippedCount,
    fileInputRef,
    folderInputRef,
    isOversized,
    handleFileUpload,
    openFile,
    removeFile,
    clearFiles,
    patchFile,
  };
}
