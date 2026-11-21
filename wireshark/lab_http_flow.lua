-- Associate cleartext HTTP/1.x request lines with Wireshark's TCP streams.
-- Load with -X lua_script:/path/to/lab_http_flow.lua (Wireshark or TShark).
-- In the GUI, use Tools > Lab 1A > HTTP requests by TCP stream.
-- Display filters: labhttp, labhttp.stream == 2, labhttp.method == "GET".
-- tcp.stream == 2 shows every frame of the corresponding TCP connection.
-- For split request lines on dynamic ports, set Decode As > HTTP for the port.
-- Session IDs are assigned by Wireshark in capture order and start at zero.
local lab = Proto("labhttp", "Lab 1A HTTP requests by TCP stream")
local f = {
    stream = ProtoField.uint32("labhttp.stream", "TCP stream", base.DEC),
    method = ProtoField.string("labhttp.method", "Method"),
    target = ProtoField.string("labhttp.target", "Request target"),
    client = ProtoField.string("labhttp.client", "Client endpoint"),
    server = ProtoField.string("labhttp.server", "Server endpoint"),
    source = ProtoField.string("labhttp.source", "Recognition"),
}
lab.fields = { f.stream, f.method, f.target, f.client, f.server, f.source }

local tcp_stream = Field.new("tcp.stream")
local tcp_payload = Field.new("tcp.payload")
local http_method = Field.new("http.request.method")
local http_uri = Field.new("http.request.uri")
local native_http = Field.new("http")
local common_methods = {
    GET = true, HEAD = true, POST = true, PUT = true, DELETE = true,
    CONNECT = true, OPTIONS = true, TRACE = true, PATCH = true,
}

local function endpoint(address, port)
    local host = tostring(address)
    if host:find(":", 1, true) then host = "[" .. host .. "]" end
    return host .. ":" .. tostring(port)
end

local function requests()
    local methods, targets = {http_method()}, {http_uri()}
    local found = {}
    for i, method in ipairs(methods) do
        if targets[i] then
            found[#found + 1] = {tostring(method), tostring(targets[i]), "Wireshark HTTP"}
        end
    end
    if #found > 0 or native_http() then return found end

    -- A dynamic-port laboratory HTTP server may have no Decode As rule.
    -- Only recognize a complete request line at the very start of a segment.
    local payload = tcp_payload()
    if not payload then return found end
    local bytes = payload.range(0, math.min(payload.len, 8192)):raw()
    local method, target = bytes:match("^([A-Z]+) ([^%s%c]+) HTTP/1%.[01]\r\n")
    if method and common_methods[method] then
        found[1] = {method, target, "TCP request line"}
    end
    return found
end

function lab.dissector(_, pinfo, tree)
    local stream = tcp_stream()
    if not stream then return end
    for _, request in ipairs(requests()) do
        local node = tree:add(lab):set_text(
            "Lab 1A · TCP stream " .. tostring(stream) .. " · " .. request[1] .. " " .. request[2])
        node:add(f.stream, stream.value):set_generated()
        node:add(f.method, request[1]):set_generated()
        node:add(f.target, request[2]):set_generated()
        node:add(f.client, endpoint(pinfo.src, pinfo.src_port)):set_generated()
        node:add(f.server, endpoint(pinfo.dst, pinfo.dst_port)):set_generated()
        node:add(f.source, request[3]):set_generated()
    end
end
register_postdissector(lab)

-- A Qt text window collects a fresh snapshot whenever the user opens the menu.
-- Field objects have packet scope; store only Lua strings and numbers.
if gui_enabled() then
    local function show_summary()
        local window = TextWindow.new("Lab 1A · HTTP requests by TCP stream")
        local grouped = {}
        local tap = Listener.new(nil, "tcp")
        function tap.packet(pinfo)
            local stream = tcp_stream()
            if not stream then return end
            local id = tonumber(tostring(stream))
            for _, request in ipairs(requests()) do
                if not grouped[id] then grouped[id] = {} end
                local rows = grouped[id]
                rows[#rows + 1] = string.format("  #%d  %s → %s   %s %s",
                    pinfo.number, endpoint(pinfo.src, pinfo.src_port),
                    endpoint(pinfo.dst, pinfo.dst_port), request[1], request[2])
            end
        end
        retap_packets()
        tap:remove()
        local ids, lines = {}, {}
        for id in pairs(grouped) do ids[#ids + 1] = id end
        table.sort(ids)
        for _, id in ipairs(ids) do
            lines[#lines + 1] = string.format("TCP stream %d  ·  %d request(s)", id, #grouped[id])
            for _, row in ipairs(grouped[id]) do lines[#lines + 1] = row end
            lines[#lines + 1] = ""
        end
        if #ids == 0 then
            lines[1] = "No cleartext HTTP/1.x request lines were found in the capture."
        end
        window:set(table.concat(lines, "\n"))
    end
    register_menu("Lab 1A/HTTP requests by TCP stream", show_summary, MENU_TOOLS_UNSORTED)
end
