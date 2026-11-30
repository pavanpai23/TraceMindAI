import { useEffect, useRef, useState } from "react";
import { Activity, Menu, X } from "lucide-react";

export default function WorkspaceSidebar({
  items,
  activeTab,
  onNavigate,
  className = "",
  children,
}) {
  const [isOpen, setIsOpen] = useState(false);
  const toggleRef = useRef(null);
  const sidebarRef = useRef(null);

  useEffect(() => {
    if (!isOpen) return undefined;
    const firstItem = sidebarRef.current?.querySelector("nav button");
    firstItem?.focus();
    const closeOnEscape = (event) => {
      if (event.key === "Escape") {
        setIsOpen(false);
        toggleRef.current?.focus();
      }
    };
    window.addEventListener("keydown", closeOnEscape);
    return () => window.removeEventListener("keydown", closeOnEscape);
  }, [isOpen]);

  const navigate = (name) => {
    setIsOpen(false);
    onNavigate(name);
  };

  return (
    <>
      <button
        ref={toggleRef}
        type="button"
        className="mobile-nav-toggle"
        aria-label={isOpen ? "Close workspace navigation" : "Open workspace navigation"}
        aria-expanded={isOpen}
        aria-controls="workspace-sidebar"
        onClick={() => setIsOpen((open) => !open)}
      >
        {isOpen ? <X size={20} /> : <Menu size={20} />}
      </button>
      {isOpen && (
        <button
          type="button"
          className="mobile-nav-backdrop"
          aria-label="Close workspace navigation"
          onClick={() => {
            setIsOpen(false);
            toggleRef.current?.focus();
          }}
        />
      )}
      <aside
        ref={sidebarRef}
        id="workspace-sidebar"
        className={`sidebar ${className} ${isOpen ? "mobile-open" : ""}`}
      >
        <div className="brand">
          <div className="brand-icon">
            <Activity size={25} />
          </div>
          <div>
            <h2>
              TraceMind<span> AI</span>
            </h2>
            <p>INTELLIGENT DEBUGGING</p>
          </div>
        </div>
        <p className="menu-label">WORKSPACE</p>
        <nav aria-label="Workspace navigation">
          {items.map(({ name, icon: Icon }) => (
            <button
              key={name}
              type="button"
              aria-current={activeTab === name ? "page" : undefined}
              className={activeTab === name ? "nav-item active" : "nav-item"}
              onClick={() => navigate(name)}
            >
              <Icon size={19} />
              {name}
            </button>
          ))}
        </nav>
        {children}
      </aside>
    </>
  );
}
