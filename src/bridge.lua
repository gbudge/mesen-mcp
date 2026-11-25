-- Minimal LuaSocket bridge for MesenCE 2.2.1's documented Lua API.
-- The MCP daemon binds a private loopback listener and supplies its port.
local socket = require("socket.core")
local port = tonumber(os.getenv("MESEN_MCP_PORT"))
if not port then error("MESEN_MCP_PORT is missing") end

local peer = assert(socket.tcp())
peer:settimeout(5)
assert(peer:connect("127.0.0.1", port))
peer:settimeout(0)
peer:send("READY\n")

local pending = ""
local pressed = {}
local release_after = 0
local watches = {}
local watch_count = 0
local watch_events = {}
local watch_event_capacity = 256
local watch_events_dropped = 0
local saved_states = {}
local next_state_callback = nil
local frame_advance_pending = nil
local trace_pending = nil
local pending_input = nil
local input_completion = nil
local end_frame_capture = nil
local last_end_frame_capture = nil
local breakpoints = {}
local breakpoint_events = {}
local breakpoint_hits = {}
local breakpoint_hits_dropped = 0
local next_breakpoint_id = 1
local next_trace_id = 1
local active_traces = {}
local input_latches = {}
local active_input = {port = 0, subport = 0}
local cdl_active = false
-- Optional pre-first-frame boundary. Setup RPCs are serviced from startFrame
-- while this is active; an explicit resume or execution request releases it.
local initial_hold_active = os.getenv("MESEN_MCP_HOLD_START") == "1"
local bridge_stopping = false
local json_encode
local take_breakpoint_json

-- Mesen exposes Debug variants for some RAM regions in some builds. Accept the
-- canonical names used by the MCP tool schemas and fall back when necessary.
local memory_aliases = {
  snesWorkRam = {"snesWorkRamDebug", "snesWorkRam"},
  nesInternalRam = {"nesInternalRamDebug", "nesInternalRam"},
  pceWorkRam = {"pceWorkRamDebug", "pceWorkRam"},
  gbaIntWorkRam = {"gbaIntWorkRamDebug", "gbaIntWorkRam"},
  gbaExtWorkRam = {"gbaExtWorkRamDebug", "gbaExtWorkRam"},
}

local function mem_type(name)
  for _, candidate in ipairs(memory_aliases[name] or {name}) do
    local value = emu.memType[candidate]
    if value ~= nil then return value end
  end
  return nil
end

local function default_cpu_type()
  local console = emu.getState().consoleType
  if console == "Nes" then return emu.cpuType.nes end
  if console == "PcEngine" then return emu.cpuType.pce end
  if console == "Gba" then return emu.cpuType.gba end
  return emu.cpuType.snes
end

local function default_memory_name()
  local console = emu.getState().consoleType
  if console == "Nes" then return "nesMemory" end
  if console == "PcEngine" then return "pceMemory" end
  if console == "Gba" then return "gbaMemory" end
  return "snesMemory"
end

local function wait_for_frame_ack()
  peer:settimeout(0.5)
  local ack, err = peer:receive("*l")
  while not ack and err == "timeout" do
    ack, err = peer:receive("*l")
  end
  peer:settimeout(0)
  if ack == "FRAME_ACK" then emu.resume() end
end

local function release_initial_hold()
  if not initial_hold_active then return false end
  initial_hold_active = false
  return true
end

local function send_line(line)
  peer:settimeout(5)
  local sent, err = peer:send(line .. "\n")
  peer:settimeout(0)
  if not sent then error("bridge send failed: " .. tostring(err)) end
end

local function send_bytes(bytes)
  peer:settimeout(5)
  local sent, err = peer:send(bytes)
  peer:settimeout(0)
  if not sent then error("bridge screenshot send failed: " .. tostring(err)) end
end

local function send_binary(bytes)
  send_line("BIN\t" .. #bytes)
  send_bytes(bytes)
end

local function send_raw_screen(start_frame, frames_advanced)
  local size = emu.getScreenSize()
  local pixels = emu.getScreenBuffer()
  local width, height = size.width, size.height
  if width < 1 or height < 1 or width * height > 1024 * 1024
      or #pixels ~= width * height then
    send_line("ERR\tinvalid raw screen dimensions")
    return
  end
  local chunks = {}
  for i = 1, #pixels do
    local pixel = pixels[i]
    chunks[i] = string.char(
      (pixel >> 24) & 255, (pixel >> 16) & 255,
      (pixel >> 8) & 255, pixel & 255
    )
  end
  local raw = table.concat(chunks)
  local cpu = start_frame and emu.getCpuState(emu.cpuType.snes) or nil
  local state_sample = ""
  if start_frame then
    local sample = {}
    for address = 0, 4095 do
      sample[#sample + 1] = string.char(emu.read(address, emu.memType.snesWorkRam))
    end
    state_sample = table.concat(sample)
  end
  local breakpoint_json = take_breakpoint_json()
  send_line("RAW\t" .. width .. "\t" .. height .. "\t" ..
    tostring(emu.getState().frameCount or 0) .. "\t" .. #raw .. "\t" ..
    tostring(start_frame or -1) .. "\t" .. tostring(frames_advanced or 0) ..
    "\t" .. tostring(cpu and cpu.pc or -1) .. "\t" .. #state_sample ..
    "\tcode_break\t" .. #breakpoint_json)
  send_bytes(raw)
  if #state_sample > 0 then send_bytes(state_sample) end
  if #breakpoint_json > 0 then send_bytes(breakpoint_json) end
end

local function read_region(name, count)
  local memory_type = mem_type(name)
  if not memory_type or emu.getMemorySize(memory_type) < count then return nil end
  local chunks = {}
  for address = 0, count - 1 do
    chunks[#chunks + 1] = string.char(emu.read(address, memory_type, false))
  end
  return table.concat(chunks)
end

local function capture_current_raw(bundle)
  local size = emu.getScreenSize()
  local pixels = emu.getScreenBuffer()
  local width, height = size.width, size.height
  if width < 1 or height < 1 or width * height > 1024 * 1024
      or #pixels ~= width * height then
    return nil
  end
  local chunks = {}
  for i = 1, #pixels do
    local pixel = pixels[i]
    chunks[i] = string.char(
      (pixel >> 24) & 255, (pixel >> 16) & 255,
      (pixel >> 8) & 255, pixel & 255
    )
  end
  local cpu = emu.getCpuState(emu.cpuType.snes)
  local workram = read_region("snesWorkRam", bundle and 131072 or 4096)
  if not workram then return nil end
  local capture = {
    width = width, height = height, raw = table.concat(chunks),
    cpu_pc = cpu and cpu.pc or -1, state_sample = workram:sub(1, 4096),
  }
  local observed_ppu = {}
  for key, value in pairs(emu.getState()) do
    if (key:sub(1, 4) == "ppu." or key == "memoryManager.masterClock" or
        key == "internalRegisters.vCounter") and
        (type(value) == "number" or type(value) == "boolean") then
      observed_ppu[key] = value
    end
  end
  capture.ppu_json = json_encode(observed_ppu)
  if bundle then
    local vram = read_region("snesVideoRam", 65536)
    local cgram = read_region("snesCgRam", 512)
    local oam = read_region("snesSpriteRam", 544)
    if not vram or not cgram or not oam then return nil end
    capture.bundle = workram .. vram .. cgram .. oam
  end
  return capture
end

local function send_captured_raw(capture, start_frame, frames_advanced)
  local breakpoint_json = take_breakpoint_json()
  send_line("RAW\t" .. capture.width .. "\t" .. capture.height .. "\t" ..
    tostring(capture.frame) .. "\t" .. #capture.raw .. "\t" ..
    tostring(start_frame or -1) .. "\t" .. tostring(frames_advanced or 0) ..
    "\t" .. tostring(capture.cpu_pc) .. "\t" .. #capture.state_sample ..
    "\tend_frame\t" .. #(capture.bundle or "") .. "\t" .. #capture.ppu_json ..
    "\t" .. #breakpoint_json)
  send_bytes(capture.raw)
  send_bytes(capture.state_sample)
  if capture.bundle then send_bytes(capture.bundle) end
  send_bytes(capture.ppu_json)
  if #breakpoint_json > 0 then send_bytes(breakpoint_json) end
end

local function json_string(value)
  local out = {'"'}
  for i = 1, #value do
    local byte = string.byte(value, i)
    if byte == 34 then
      out[#out + 1] = '\\"'
    elseif byte == 92 then
      out[#out + 1] = '\\\\'
    elseif byte == 8 then
      out[#out + 1] = '\\b'
    elseif byte == 9 then
      out[#out + 1] = '\\t'
    elseif byte == 10 then
      out[#out + 1] = '\\n'
    elseif byte == 12 then
      out[#out + 1] = '\\f'
    elseif byte == 13 then
      out[#out + 1] = '\\r'
    elseif byte < 32 then
      out[#out + 1] = string.format('\\u%04x', byte)
    else
      out[#out + 1] = string.char(byte)
    end
  end
  out[#out + 1] = '"'
  return table.concat(out)
end

json_encode = function(value, depth)
  depth = depth or 0
  if depth > 5 then return "null" end
  local kind = type(value)
  if kind == "nil" then return "null" end
  if kind == "boolean" then return value and "true" or "false" end
  if kind == "number" then
    if value ~= value or value == math.huge or value == -math.huge then return "null" end
    return string.format("%.17g", value)
  end
  if kind == "string" then return json_string(value) end
  if kind ~= "table" then return "null" end

  local array_length = #value
  local is_array = true
  for key, _ in pairs(value) do
    if type(key) ~= "number" or key < 1 or key > array_length or key % 1 ~= 0 then
      is_array = false
      break
    end
  end
  local out = {}
  if is_array then
    for i = 1, array_length do
      out[#out + 1] = json_encode(value[i], depth + 1)
    end
    return "[" .. table.concat(out, ",") .. "]"
  end

  for key, item in pairs(value) do
    if type(key) == "string" then
      out[#out + 1] = json_string(key) .. ":" .. json_encode(item, depth + 1)
    end
  end
  return "{" .. table.concat(out, ",") .. "}"
end

local function send_json(value)
  send_line("JSON\t" .. json_encode(value))
end

local function push_watch_event(event)
  if #watch_events >= watch_event_capacity then
    watch_events_dropped = watch_events_dropped + 1
    return
  end
  watch_events[#watch_events + 1] = event
end

local function with_breakpoints(result)
  if #breakpoint_hits > 0 then
    result.breakpoint_hits = breakpoint_hits
    result.breakpoint_hit = breakpoint_hits[1]
    breakpoint_hits = {}
  end
  if breakpoint_hits_dropped > 0 then
    result.breakpoint_hits_dropped = breakpoint_hits_dropped
    breakpoint_hits_dropped = 0
  end
  return result
end

take_breakpoint_json = function()
  if #breakpoint_hits == 0 and breakpoint_hits_dropped == 0 then return "" end
  local wrapper = with_breakpoints({})
  local payload = {breakpoint_hits = wrapper.breakpoint_hits or {}}
  if wrapper.breakpoint_hits_dropped then
    payload.breakpoint_hits_dropped = wrapper.breakpoint_hits_dropped
  end
  return json_encode(payload)
end

local function cpu_type(name)
  if not name or name == "" then return default_cpu_type() end
  if name == "main" then return default_cpu_type() end
  return emu.cpuType[name]
end

local function button_table(names)
  local result = {}
  for name in string.gmatch(names or "", "[^,]+") do result[name] = true end
  return result
end

local function send_input(input)
  if active_input.subport and active_input.subport ~= 0 then
    emu.setInput(input, active_input.port, active_input.subport)
  else
    -- Stock MesenCE 2.2.1 handles the two-argument SNES form reliably;
    -- the three-argument form is reserved for explicit subport requests.
    emu.setInput(input, active_input.port or 0)
  end
end

local function merged_active_input()
  local input = {}
  local key = tostring(active_input.port or 0) .. ":" .. tostring(active_input.subport or 0)
  local latch = input_latches[key]
  if latch then
    for name, _ in pairs(latch.buttons) do input[name] = true end
  end
  for name, _ in pairs(pressed) do input[name] = true end
  return input
end

local function set_buttons(names, port, subport)
  local next_pressed = {}
  for name in string.gmatch(names, "[^,]+") do
    next_pressed[name] = true
  end
  if port ~= nil then active_input.port = port end
  if subport ~= nil then active_input.subport = subport end
  local input = {}
  for name, _ in pairs(pressed) do input[name] = false end
  for name, _ in pairs(next_pressed) do input[name] = true end
  send_input(input)
  pressed = next_pressed
end

local function handle_command(name, rest)
  if name == "INPUT" then
      local frames, buttons, port_text, subport_text =
        rest:match("^(%d+)\t([^\t]+)\t?(%d*)\t?(%d*)$")
      frames = tonumber(frames)
      local port = tonumber(port_text) or 0
      local subport = tonumber(subport_text) or 0
      if frames and frames >= 1 and frames <= 300 and not pending_input then
        local state = emu.getState()
        release_initial_hold()
        set_buttons(buttons, port, subport)
        release_after = frames + 1
        breakpoint_hits = {}
        breakpoint_hits_dropped = 0
        pending_input = {frames = frames, start_frame = state.frameCount}
      else
        send_line("ERR\tinvalid or overlapping frame duration")
      end
    elseif name == "FRAME_ADVANCE" or name == "FRAME_ADVANCE_CAPTURE" or
        name == "FRAME_ADVANCE_END_FRAME" or name == "FRAME_ADVANCE_END_FRAME_BUNDLE" then
      local frames_text = rest:match("^(%d+)$")
      local frames = tonumber(frames_text)
      if not frames or frames < 1 or frames > 300 or frame_advance_pending then
        send_line("ERR\tinvalid or overlapping frame advance")
      else
        local state = emu.getState()
        release_initial_hold()
        local end_frame = name == "FRAME_ADVANCE_END_FRAME" or name == "FRAME_ADVANCE_END_FRAME_BUNDLE"
        frame_advance_pending = {
          frames = frames, start_frame = state.frameCount,
          capture = name == "FRAME_ADVANCE_CAPTURE" or end_frame,
          capture_end_frame = end_frame,
          capture_bundle = name == "FRAME_ADVANCE_END_FRAME_BUNDLE",
        }
        breakpoint_hits = {}
        breakpoint_hits_dropped = 0
        end_frame_capture = end_frame
        last_end_frame_capture = nil
        -- A one-frame ppuFrame step can break in the current frame before
        -- any endFrame callback. Arm a later break, then request the break
        -- at the target endFrame instead; only return if frame ids agree.
        emu.step(end_frame and frames == 1 and 2 or frames, emu.stepType.ppuFrame)
      end
    elseif name == "TRACE_FRAMES" then
      local frames_text, x_text, y_text, sprite_text =
        rest:match("^(%d+)\t(%d+)\t(%d+)\t(%d+)$")
      local frames, x, y, sprite = tonumber(frames_text), tonumber(x_text),
        tonumber(y_text), tonumber(sprite_text)
      if not frames or frames < 1 or frames > 300 or not x or x < 0 or x >= 131072 or
          not y or y < 0 or y >= 131072 or not sprite or sprite < 0 or sprite > 127 or
          trace_pending or frame_advance_pending then
        send_line("ERR\tinvalid or overlapping per-frame trace")
      else
        release_initial_hold()
        trace_pending = {
          frames = frames, start_frame = emu.getState().frameCount,
          x = x, y = y, sprite = sprite, samples = {},
        }
        breakpoint_hits = {}
        breakpoint_hits_dropped = 0
        emu.step(frames, emu.stepType.ppuFrame)
      end
    elseif name == "SAVESTATE_CREATE" then
      local state_id = rest
      if not state_id:match("^s%d+$") or saved_states[state_id] then
        send_line("ERR\tinvalid or duplicate save-state id")
      else
        next_state_callback = {kind = "save", state_id = state_id}
        next_state_callback.reference = emu.addMemoryCallback(function()
          local request = next_state_callback
          next_state_callback = nil
          emu.removeMemoryCallback(request.reference, emu.callbackType.exec, 0, 0xFFFFFF,
            default_cpu_type(), mem_type(default_memory_name()))
          local ok, state = pcall(emu.createSavestate)
          if ok and type(state) == "string" then
            saved_states[request.state_id] = state
            local emu_state = emu.getState()
            local header = {}
            for i = 1, math.min(16, #state) do
              header[#header + 1] = string.format("%02x", state:byte(i))
            end
            send_json({
              savestate_id = request.state_id,
              created = true,
              frame = emu_state.frameCount,
              state_size = #state,
              state_header_hex = table.concat(header),
            })
          else
            send_line("ERR\tcould not create save state")
          end
        end, emu.callbackType.exec, 0, 0xFFFFFF, default_cpu_type(), mem_type(default_memory_name()))
      end
    elseif name == "SAVESTATE_RESTORE" then
      local state_id = rest
      if not saved_states[state_id] then
        send_line("ERR\tunknown save-state id")
      else
        next_state_callback = {kind = "restore", state_id = state_id}
        next_state_callback.reference = emu.addMemoryCallback(function()
          local request = next_state_callback
          next_state_callback = nil
          emu.removeMemoryCallback(request.reference, emu.callbackType.exec, 0, 0xFFFFFF,
            default_cpu_type(), mem_type(default_memory_name()))
          local ok = pcall(emu.loadSavestate, saved_states[request.state_id])
          if ok then
            local emu_state = emu.getState()
            send_json({
              savestate_id = request.state_id,
              restored = true,
              frame = emu_state.frameCount,
            })
          else
            send_line("ERR\tcould not restore save state")
          end
        end, emu.callbackType.exec, 0, 0xFFFFFF, default_cpu_type(), mem_type(default_memory_name()))
      end
    elseif name == "RELEASE" then
      set_buttons("")
      release_after = 0
      send_line("OK")
    elseif name == "RELEASE_HOLD" then
      local released = release_initial_hold()
      send_json({released = released, frame = emu.getState().frameCount})
    elseif name == "HOLD_STATUS" then
      send_json({hold_active = initial_hold_active, frame = emu.getState().frameCount})
    elseif name == "STATUS" then
      local state = emu.getState()
      send_line("STATUS\t" .. tostring(state.frameCount or 0) .. "\t" .. tostring(state.consoleType or "unknown"))
    elseif name == "RUNTIME_INFO" then
      local state = emu.getState()
      local size = emu.getScreenSize()
      local surface = emu.getDrawSurfaceSize(emu.drawSurface.consoleScreen)
      send_json({
        frame = state.frameCount, console = state.consoleType,
        region = state.region, clock_rate = state.clockRate,
        screen_size = size, surface = surface, input = emu.getInput(0),
      })
    elseif name == "STATE_SUMMARY" then
      local summary = {}
      for key, value in pairs(emu.getState()) do
        if type(value) == "number" or type(value) == "boolean" or type(value) == "string" then
          summary[key] = value
        elseif type(value) == "table" then
          local shallow = {}
          for subkey, subvalue in pairs(value) do
            if type(subvalue) == "number" or type(subvalue) == "boolean" or
                type(subvalue) == "string" then
              shallow[subkey] = subvalue
            end
          end
          summary[key] = shallow
        end
      end
      send_json(summary)
    elseif name == "RESET" then
      set_buttons("")
      release_after = 0
      release_initial_hold()
      local ok, err = pcall(emu.reset)
      if ok then
        saved_states = {}
        send_json({reset = true, frame = emu.getState().frameCount})
      else
        send_line("ERR\treset failed: " .. tostring(err))
      end
    elseif name == "RAW_SCREEN" then
      send_raw_screen()
    elseif name == "CPU_STATE" then
      local ct = cpu_type(rest)
      if not ct then
        send_line("ERR\tunknown CPU type")
      else
        send_json(emu.getCpuState(ct))
      end
    elseif name == "MEMORY_READ" then
      local memory_name, address_text, length_text = rest:match("^([^\t]+)\t(%d+)\t(%d+)$")
      local memory_type = memory_name and mem_type(memory_name)
      local address = tonumber(address_text)
      local length = tonumber(length_text)
      if not memory_type or not address or not length or length < 1 or length > 256 then
        send_line("ERR\tinvalid memory read request")
      else
        local size = emu.getMemorySize(memory_type)
        if address < 0 or address + length > size then
          send_line("ERR\tmemory read is outside the selected memory region")
        else
          local bytes = {}
          local hex = {}
          for i = 0, length - 1 do
            local byte = emu.read(address + i, memory_type, false)
            bytes[#bytes + 1] = byte
            hex[#hex + 1] = string.format("%02X", byte)
          end
          send_json({
            memory_type = memory_name,
            address = address,
            length = length,
            hex = table.concat(hex, " "),
            bytes = bytes,
          })
        end
      end
    elseif name == "MEMORY_DUMP" then
      local memory_name, address_text, length_text = rest:match("^([^\t]+)\t(%d+)\t(%d+)$")
      local memory_type = memory_name and mem_type(memory_name)
      local address = tonumber(address_text)
      local length = tonumber(length_text)
      if not memory_type or not address or not length or length < 1 or length > 1048576 then
        send_line("ERR\tinvalid memory dump request")
      else
        local size = emu.getMemorySize(memory_type)
        if address + length > size then
          send_line("ERR\tmemory dump is outside the selected memory region")
        else
          local chunks = {}
          for i = 0, length - 1 do
            chunks[#chunks + 1] = string.char(emu.read(address + i, memory_type, false))
          end
          send_binary(table.concat(chunks))
        end
      end
    elseif name == "GRAPHICS_DUMP" then
      local chunks = {}
      local regions = {
        {"snesVideoRam", 65536},
        {"snesCgRam", 512},
        {"snesSpriteRam", 544},
      }
      local valid = true
      for _, region in ipairs(regions) do
        local memory_type = mem_type(region[1])
        if not memory_type or emu.getMemorySize(memory_type) < region[2] then
          valid = false
          break
        end
        local bytes = {}
        for i = 0, region[2] - 1 do
          bytes[#bytes + 1] = string.char(emu.read(i, memory_type, false))
        end
        chunks[#chunks + 1] = table.concat(bytes)
      end
      if not valid then
        send_line("ERR\tMesen did not expose VRAM, CGRAM, and OAM")
      else
        send_binary(table.concat(chunks))
      end
    elseif name == "SOUND_DUMP" then
      local spc_state = emu.getCpuState(emu.cpuType.spc)
      if not spc_state then
        send_line("ERR\tSPC CPU state is unavailable")
      else
        local signature = "SNES-SPC700 Sound File Data v0.30"
        local header = {}
        for i = 1, #signature do
          header[#header + 1] = string.byte(signature, i)
        end
        header[#header + 1] = 0x1A
        header[#header + 1] = 0x1A
        header[#header + 1] = 0x27
        header[#header + 1] = 30
        while #header < 256 do header[#header + 1] = 0 end
        local pc = spc_state.pc or spc_state.PC or 0
        header[0x26] = pc % 256
        header[0x27] = math.floor(pc / 256) % 256
        header[0x28] = spc_state.a or spc_state.A or 0
        header[0x29] = spc_state.x or spc_state.X or 0
        header[0x2A] = spc_state.y or spc_state.Y or 0
        header[0x2B] = spc_state.ps or spc_state.PS or 0
        header[0x2C] = spc_state.sp or spc_state.SP or 0
        local chunks = {string.char(table.unpack(header))}
        local function append_memory(memory_name, length)
          local memory_type = mem_type(memory_name)
          if not memory_type or emu.getMemorySize(memory_type) < length then return false end
          local bytes = {}
          for i = 0, length - 1 do
            bytes[#bytes + 1] = string.char(emu.read(i, memory_type, false))
          end
          chunks[#chunks + 1] = table.concat(bytes)
          return true
        end
        if not append_memory("spcRam", 65536) or not append_memory("spcDspRegisters", 128) then
          send_line("ERR\tMesen did not expose the required SPC RAM or DSP registers")
          return
        end
        chunks[#chunks + 1] = string.rep("\0", 64)
        if not append_memory("spcRom", 64) then
          send_line("ERR\tMesen did not expose the SPC IPL ROM")
          return
        end
        send_binary(table.concat(chunks))
      end
    elseif name == "WATCH_ADD" then
      local watch_id, memory_name, address_text, length_text, access =
        rest:match("^([%w_-]+)\t([%w_]+)\t(%d+)\t(%d+)\t([%w]+)$")
      local memory_type = memory_name and mem_type(memory_name)
      local address = tonumber(address_text)
      local length = tonumber(length_text)
      local callback_type = access and emu.callbackType[access]
      if not watch_id or not memory_type or not address or not length or
          length < 1 or length > 256 or not callback_type or watches[watch_id] then
        send_line("ERR\tinvalid or duplicate watch request")
      elseif watch_count >= 8 then
        send_line("ERR\tat most 8 watches may be active")
      else
        local memory_size = emu.getMemorySize(memory_type)
        if address + length > memory_size then
          send_line("ERR\twatch range is outside the selected memory region")
        else
          local last_address = address + length - 1
          local callback_cpu = default_cpu_type()
          local reference = emu.addMemoryCallback(function(hit_address, value)
            local state_ok, cpu_state = pcall(emu.getCpuState, callback_cpu)
            cpu_state = state_ok and cpu_state or nil
            local state = emu.getState()
            push_watch_event({
              watch_id = watch_id,
              access = access,
              address = hit_address,
              value = value,
              frame = state.frameCount,
              pc = cpu_state and (cpu_state.pc or cpu_state.PC) or nil,
              bank = cpu_state and (cpu_state.k or cpu_state.K) or nil,
              cycle = cpu_state and (cpu_state.cycleCount or cpu_state.CycleCount) or nil,
            })
          end, callback_type, address, last_address, callback_cpu, memory_type)
          watches[watch_id] = {
            reference = reference,
            callback_type = callback_type,
            memory_type = memory_type,
            address = address,
            last_address = last_address,
            access = access,
            cpu_type = callback_cpu,
          }
          watch_count = watch_count + 1
          send_json({
            watch_id = watch_id,
            memory_type = memory_name,
            address = address,
            length = length,
            access = access,
            active = true,
          })
        end
      end
    elseif name == "WATCH_LIST" then
      local active = {}
      for watch_id, watch in pairs(watches) do
        active[#active + 1] = {
          watch_id = watch_id,
          address = watch.address,
          length = watch.last_address - watch.address + 1,
          access = watch.access,
        }
      end
      table.sort(active, function(a, b) return a.watch_id < b.watch_id end)
      send_json({
        watches = active,
        events = watch_events,
        dropped_events = watch_events_dropped,
      })
    elseif name == "WATCH_CLEAR" then
      local watch_id = rest
      local removed = 0
      for id, watch in pairs(watches) do
        if watch_id == "*" or watch_id == id then
          emu.removeMemoryCallback(
            watch.reference,
            watch.callback_type,
            watch.address,
            watch.last_address,
            watch.cpu_type or default_cpu_type(),
            watch.memory_type
          )
          watches[id] = nil
          watch_count = watch_count - 1
          removed = removed + 1
        end
      end
      if watch_id == "*" then
        watch_events = {}
        watch_events_dropped = 0
      end
      send_json({removed = removed, active_watches = watch_count})
    elseif name == "BREAKPOINT_ADD" then
      local id, memory_name, address_text, length_text, access, cpu_name =
        rest:match("^([%w_-]+)\t([%w_]+)\t(%d+)\t(%d+)\t([%w]+)\t?([%w_]*)$")
      local memory_type = memory_name and mem_type(memory_name)
      local address = tonumber(address_text)
      local length = tonumber(length_text)
      local callback_type = access and emu.callbackType[access]
      local ct = cpu_type(cpu_name)
      if not id or not memory_type or not address or not length or
          length < 1 or length > 4096 or not callback_type or not ct or breakpoints[id] then
        send_line("ERR\tinvalid or duplicate breakpoint request")
      elseif address + length > emu.getMemorySize(memory_type) then
        send_line("ERR\tbreakpoint range is outside the selected memory region")
      else
        local last_address = address + length - 1
        local ok, reference = pcall(emu.addMemoryCallback, function(hit_address, value)
          local state_ok, state = pcall(emu.getCpuState, ct)
          if not state_ok then state = nil end
          local hit = {
            breakpoint_id = id, access = access, address = hit_address,
            value = value, memory_type = memory_name,
            cpu_type = (cpu_name and cpu_name ~= "") and cpu_name or "snes",
            frame = emu.getState().frameCount or 0,
            pc = state and (state.pc or state.PC) or nil,
            bank = state and (state.k or state.K) or nil,
            cycle = state and (state.cycleCount or state.CycleCount) or nil,
          }
          breakpoint_events[#breakpoint_events + 1] = hit
          if #breakpoint_events > 256 then table.remove(breakpoint_events, 1) end
          -- Only report and interrupt an in-flight bounded operation. A passive
          -- watch or an idle session must not be left paused by a breakpoint
          -- hit, nor by an unbounded hit list.
          if frame_advance_pending or trace_pending or pending_input then
            if #breakpoint_hits < 256 then
              breakpoint_hits[#breakpoint_hits + 1] = hit
              if #breakpoint_hits == 1 then
                emu.breakExecution()
              end
            else
              breakpoint_hits_dropped = breakpoint_hits_dropped + 1
            end
          end
        end, callback_type, address, last_address, ct, memory_type)
        if not ok then
          send_line("ERR\tcould not install breakpoint: " .. tostring(reference))
        else
          breakpoints[id] = {
            reference = reference, callback_type = callback_type,
            memory_type = memory_type, memory_name = memory_name,
            address = address, last_address = last_address,
            access = access, cpu_type = ct, cpu_name = cpu_name,
          }
          send_json({
            breakpoint_id = id, memory_type = memory_name, address = address,
            length = length, access = access, active = true,
          })
        end
      end
    elseif name == "BREAKPOINT_LIST" then
      local active = {}
      for id, breakpoint in pairs(breakpoints) do
        active[#active + 1] = {
          breakpoint_id = id, memory_type = breakpoint.memory_name,
          address = breakpoint.address,
          length = breakpoint.last_address - breakpoint.address + 1,
          access = breakpoint.access, cpu_type = breakpoint.cpu_name or "snes",
        }
      end
      table.sort(active, function(a, b) return a.breakpoint_id < b.breakpoint_id end)
      send_json({breakpoints = active, events = breakpoint_events})
    elseif name == "BREAKPOINT_CLEAR" then
      local id = rest
      local removed = 0
      for breakpoint_id, breakpoint in pairs(breakpoints) do
        if id == "*" or id == breakpoint_id then
          emu.removeMemoryCallback(
            breakpoint.reference, breakpoint.callback_type,
            breakpoint.address, breakpoint.last_address,
            breakpoint.cpu_type, breakpoint.memory_type
          )
          breakpoints[breakpoint_id] = nil
          removed = removed + 1
        end
      end
      if id == "*" then breakpoint_events = {} end
      local remaining = 0
      for _ in pairs(breakpoints) do remaining = remaining + 1 end
      send_json({removed = removed, active_breakpoints = remaining})
    elseif name == "TRACE_START" then
      local cpu_name = rest
      local ct = cpu_type(cpu_name)
      if not ct then
        send_line("ERR\tunknown CPU type")
      else
        local id = "t" .. tostring(next_trace_id)
        next_trace_id = next_trace_id + 1
        local cycles_ok, cycles = pcall(emu.getCpuCycleCount, ct)
        active_traces[id] = {
          trace_id = id, cpu_type = (cpu_name and cpu_name ~= "") and cpu_name or "snes",
          start_frame = emu.getState().frameCount or 0,
          start_master_clock = emu.getMasterClock(),
          start_cpu_cycles = cycles_ok and cycles or nil,
          active = true,
        }
        send_json(active_traces[id])
      end
    elseif name == "TRACE_STOP" then
      local id = rest
      local trace = active_traces[id]
      if not trace then
        send_line("ERR\tunknown trace id")
      else
        local ct = cpu_type(trace.cpu_type)
        local cycles_ok, cycles = pcall(emu.getCpuCycleCount, ct)
        local end_frame = emu.getState().frameCount or 0
        trace.end_frame = end_frame
        trace.end_master_clock = emu.getMasterClock()
        trace.end_cpu_cycles = cycles_ok and cycles or nil
        trace.elapsed_frames = end_frame - trace.start_frame
        trace.elapsed_master_clocks = trace.end_master_clock - trace.start_master_clock
        if trace.start_cpu_cycles and trace.end_cpu_cycles then
          trace.elapsed_cpu_cycles = trace.end_cpu_cycles - trace.start_cpu_cycles
        end
        trace.active = false
        active_traces[id] = nil
        send_json(trace)
      end
    elseif name == "TRACE_LIST" then
      local active = {}
      for _, trace in pairs(active_traces) do active[#active + 1] = trace end
      table.sort(active, function(a, b) return a.trace_id < b.trace_id end)
      send_json({traces = active})
    elseif name == "CDL_START" then
      cdl_active = true
      send_json({
        active = true,
        note = "Mesen records CDL data continuously; this marks the coverage window as active.",
      })
    elseif name == "CDL_STOP" then
      cdl_active = false
      send_json({active = false})
    elseif name == "CDL_SIZE" then
      local memory_name = rest
      local memory_type = mem_type(memory_name)
      if not memory_type then
        send_line("ERR\tunknown memory type")
      else
        send_json({
          memory_type = memory_name, size = emu.getMemorySize(memory_type),
          active = cdl_active,
        })
      end
    elseif name == "CDL_DUMP" then
      local memory_name, offset_text, length_text = rest:match("^([%w_]+)\t(%d+)\t(%d+)$")
      local memory_type = memory_name and mem_type(memory_name)
      local offset = tonumber(offset_text)
      local length = tonumber(length_text)
      if not memory_type or not offset or not length or length < 1 or length > 4194304 then
        send_line("ERR\tinvalid CDL dump request")
      elseif offset + length > emu.getMemorySize(memory_type) then
        send_line("ERR\tCDL dump is outside the selected memory region")
      else
        local data = emu.getCdlData(memory_type)
        if type(data) ~= "table" then
          send_line("ERR\tCDL data is unavailable")
        else
          local chunks = {}
          for address = offset, offset + length - 1 do
            chunks[#chunks + 1] = string.char((data[address] or 0) & 255)
          end
          send_binary(table.concat(chunks))
        end
      end
    elseif name == "MEMORY_WRITE" then
      local memory_name, address_text, bytes_text = rest:match("^([%w_]+)\t(%d+)\t([%d,]+)$")
      local memory_type = memory_name and mem_type(memory_name)
      local address = tonumber(address_text)
      local values = {}
      for value in string.gmatch(bytes_text or "", "[^,]+") do
        values[#values + 1] = tonumber(value)
      end
      if not memory_type or not address or #values < 1 or #values > 4096 then
        send_line("ERR\tinvalid memory write request")
      elseif address + #values > emu.getMemorySize(memory_type) then
        send_line("ERR\tmemory write is outside the selected memory region")
      else
        local ok, err = pcall(function()
          for index, value in ipairs(values) do
            if not value or value < 0 or value > 255 then error("invalid byte value") end
            emu.write(address + index - 1, value, memory_type)
          end
        end)
        if not ok then
          send_line("ERR\tmemory write failed: " .. tostring(err))
        else
          send_json({memory_type = memory_name, address = address, length = #values, written = true})
        end
      end
    elseif name == "CPU_STATE_SET" then
      local cpu_name, assignments = rest:match("^([%w_]*)\t?(.*)$")
      local ct = cpu_type(cpu_name)
      local state = {}
      for pair in string.gmatch(assignments or "", "[^,]+") do
        local key, value = pair:match("^([%w_]+)=(.*)$")
        if key then
          local number = tonumber(value)
          if value == "true" then state[key] = true
          elseif value == "false" then state[key] = false
          elseif number then state[key] = number
          else state[key] = value end
        end
      end
      if not ct or next(state) == nil then
        send_line("ERR\tinvalid CPU state request")
      else
        local ok, err = pcall(emu.setCpuState, state, ct)
        if not ok then
          send_line("ERR\tCPU state update failed: " .. tostring(err))
        else
          send_json({cpu_type = (cpu_name and cpu_name ~= "") and cpu_name or "snes", updated = true})
        end
      end
    elseif name == "CONSOLE_STATE" then
      send_json(emu.getState())
    elseif name == "ROM_INFO" then
      send_json(emu.getRomInfo())
    elseif name == "INPUT_SET" then
      local port_text, subport_text, buttons = rest:match("^(%d+)\t(%d+)\t(.-)$")
      local port = tonumber(port_text)
      local subport = tonumber(subport_text)
      if not port or not subport or port > 5 or subport > 7 then
        send_line("ERR\tinvalid input port or subport")
      else
        local key = tostring(port) .. ":" .. tostring(subport)
        if buttons == "" then
          input_latches[key] = nil
        else
          input_latches[key] = {port = port, subport = subport, buttons = button_table(buttons)}
        end
        send_json({port = port, subport = subport, buttons = buttons, active = buttons ~= ""})
      end
    elseif name == "INPUT_GET" then
      local port_text, subport_text = rest:match("^(%d+)\t(%d+)$")
      local port = tonumber(port_text)
      local subport = tonumber(subport_text)
      if not port or not subport or port > 5 or subport > 7 then
        send_line("ERR\tinvalid input port or subport")
      else
        local latch = input_latches[tostring(port) .. ":" .. tostring(subport)]
        local ok, polled = pcall(emu.getInput, port, subport)
        send_json({
          port = port, subport = subport,
          desired = latch and latch.buttons or {},
          polled = ok and polled or nil,
        })
      end
    elseif name == "SCREENSHOT" then
      local png = emu.takeScreenshot()
      send_line("PNG\t" .. #png)
      send_bytes(png)
    elseif name == "QUIT" then
      set_buttons("")
      bridge_stopping = true
      send_line("OK")
      emu.stop(0)
    else
      send_line("ERR\tunknown command")
    end
end

local function process_bridge_command(timeout)
  peer:settimeout(timeout)
  local chunk, err, partial = peer:receive("*l")
  peer:settimeout(0)
  if chunk then
    pending = pending .. chunk .. "\n"
  elseif partial and #partial > 0 then
    pending = pending .. partial
  elseif err == "closed" then
    error("bridge connection closed")
  end
  if pending:find("\n", 1, true) then
    local command = pending:match("^(.-)\n")
    pending = pending:sub(#command + 2)
    local name, rest = command:match("^([^\t]+)\t?(.*)$")
    handle_command(name, rest)
    return true
  end
  return false
end

local function on_input_polled()
  -- Persistent input latches are applied every poll; bounded controller_input
  -- presses are reapplied by the release_after block below.
  for _, latch in pairs(input_latches) do
    if latch.subport == 0 then
      emu.setInput(latch.buttons, latch.port)
    else
      emu.setInput(latch.buttons, latch.port, latch.subport)
    end
  end
  process_bridge_command(0)

  if release_after > 0 then
    release_after = release_after - 1
    if release_after == 0 then
      set_buttons("")
      if pending_input then
        input_completion = pending_input
        pending_input = nil
        emu.breakExecution()
      end
    else
      -- setInput is only effective until the *next* inputPolled callback.
      -- Reapply both bounded presses and any persistent latch for this port.
      send_input(merged_active_input())
    end
  end
end

emu.addEventCallback(on_input_polled, emu.eventType.inputPolled)
emu.addEventCallback(function()
  -- Service bounded setup RPCs before the first frame executes. LuaSocket's
  -- short receive timeout keeps this a deterministic command boundary rather
  -- than a busy wait with wall-clock frame progression.
  while initial_hold_active and not bridge_stopping do
    process_bridge_command(0.05)
  end
end, emu.eventType.startFrame)
emu.addEventCallback(function()
  if trace_pending then
    local sample = trace_pending
    local frame = (emu.getState().frameCount or 0) + 1
    local oam = sample.sprite * 4
    sample.samples[#sample.samples + 1] = {
      frame = frame,
      x = emu.read(sample.x, emu.memType.snesWorkRam, false),
      y = emu.read(sample.y, emu.memType.snesWorkRam, false),
      sprite_x = emu.read(oam, emu.memType.snesSpriteRam, false),
      sprite_y = emu.read(oam + 1, emu.memType.snesSpriteRam, false),
    }
  end
  if end_frame_capture and frame_advance_pending then
    local state = emu.getState()
    local final_frame = (state.frameCount or 0) + 1 >=
      frame_advance_pending.start_frame + frame_advance_pending.frames
    local capture = capture_current_raw(frame_advance_pending.capture_bundle and final_frame)
      if capture then
        capture.frame = (state.frameCount or 0) + 1
        capture.before_frame = state.frameCount or 0
        last_end_frame_capture = capture
        if final_frame and frame_advance_pending.frames == 1 then
          emu.breakExecution()
        end
    end
  end
end, emu.eventType.endFrame)
emu.addEventCallback(function()
  if trace_pending then
    local trace = trace_pending
    trace_pending = nil
    local state = emu.getState()
    send_json(with_breakpoints({
      frames_advanced = trace.frames, start_frame = trace.start_frame,
      frame = state.frameCount, samples = trace.samples,
    }))
    wait_for_frame_ack()
    return
  end
  if frame_advance_pending then
    local requested = frame_advance_pending
    frame_advance_pending = nil
    local state = emu.getState()
    if requested.capture_end_frame then
      if last_end_frame_capture and
          last_end_frame_capture.frame == state.frameCount then
        send_captured_raw(last_end_frame_capture, requested.start_frame, requested.frames)
      else
        -- Never present a code-break buffer or an earlier end-frame as
        -- the requested frame's exact end-frame capture.
        send_line("ERR\tno matching end-frame capture for completed step" ..
          " (start=" .. tostring(requested.start_frame) ..
          ", requested=" .. tostring(requested.frames) ..
          ", at_break=" .. tostring(state.frameCount) ..
          ", last_end=" .. tostring(last_end_frame_capture and
            last_end_frame_capture.frame or "none") .. ")")
      end
      end_frame_capture = nil
      last_end_frame_capture = nil
    elseif requested.capture then
      send_raw_screen(requested.start_frame, requested.frames)
    else
      send_json(with_breakpoints({
        frames_advanced = requested.frames,
        start_frame = requested.start_frame,
        frame = state.frameCount,
      }))
    end
    -- Keep the exact step boundary stable until the next request acknowledges.
    wait_for_frame_ack()
  elseif input_completion then
    local completed = input_completion
    input_completion = nil
    local state = emu.getState()
    send_json(with_breakpoints({
      frames_held = completed.frames,
      start_frame = completed.start_frame,
      released = true,
      frame = state.frameCount,
    }))
    wait_for_frame_ack()
  end
end, emu.eventType.codeBreak)
