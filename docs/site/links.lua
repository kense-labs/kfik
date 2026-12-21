-- Pandoc filter for the kfik documentation site (docs/site/build.py).
-- Preserves repository layout so relative links work on both GitHub and the static site.

local function rewrite(target)
  if target:match("^%a[%w+.-]*:") then return target end
  local path, frag = target:match("^([^#]*)(#?.*)$")
  if path == "" then return target end
  if path == "IMPLEMENTATION_PLAN.md" then
    return "https://github.com/kense-labs/kfik/blob/main/IMPLEMENTATION_PLAN.md" .. frag
  end
  if path:match("%.github/workflows/") then
    local wf = path:match("(%.github/workflows/.+)$")
    return "https://github.com/kense-labs/kfik/blob/main/" .. wf .. frag
  end
  local dir, file = path:match("^(.-)([^/]*)$")
  if file == "README.md" then
    file = "index.html"
  elseif file:match("%.md$") then
    file = file:gsub("%.md$", ".html")
  elseif file:match("%.k$") or file:match("%.kcl$") or file:match("%.c$") or file:match("%.h$") then
    file = file .. ".html"
  elseif file == "LICENSE" then
    file = "LICENSE.html"
  end
  return dir .. file .. frag
end

function Link(el)
  el.target = rewrite(el.target)
  return el
end

local function html_escape(s)
  return (s:gsub("&", "&amp;"):gsub("<", "&lt;"):gsub(">", "&gt;"))
end

-- Normalize fenced code block languages so Pandoc uses our KDE syntax definitions
-- (`klang.xml` for K, `kcl.xml` for KCL/ACL), and emit clean Mermaid diagram wrappers.
function CodeBlock(el)
  for _, cls in ipairs(el.classes) do
    if cls == "mermaid" then
      return pandoc.RawBlock(
        "html",
        '<div class="kui-mermaid-wrap"><div class="mermaid">' .. html_escape(el.text) .. '</div></div>'
      )
    end
  end
  local map = {
    k = "klang",
    K = "klang",
    acl = "kcl",
    sh = "bash",
    shell = "bash",
  }
  for i, cls in ipairs(el.classes) do
    if map[cls] then
      el.classes[i] = map[cls]
    end
  end
  return el
end

-- Drop GitHub-only <details> TOC blocks since the KUI shell provides sidebar & right outline.
function Pandoc(doc)
  local out = {}
  local blocks = doc.blocks
  local i = 1
  while i <= #blocks do
    local b = blocks[i]
    local is_toc = false
    if b.t == "RawBlock" and b.text:match("<details>") then
      if b.text:match("Table of contents") or b.text:match("目录") then
        is_toc = true
      else
        local n = blocks[i + 1]
        is_toc = n ~= nil and n.t == "RawBlock" and (n.text:match("Table of contents") ~= nil or n.text:match("目录") ~= nil)
      end
    end
    if is_toc then
      while i <= #blocks and not (blocks[i].t == "RawBlock" and blocks[i].text:match("</details>")) do
        i = i + 1
      end
      i = i + 1
    else
      table.insert(out, b)
      i = i + 1
    end
  end
  doc.blocks = out
  return doc
end
