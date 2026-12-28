-- Minimal LuaSocket bridge for MesenCE 2.2.1's documented Lua API.
-- The MCP daemon binds a private loopback listener and supplies its port.
local socket = require("socket.core")
local port = tonumber(os.getenv("MESEN_MCP_PORT"))
if not port then error("MESEN_MCP_PORT is missing") end

local peer = assert(socket.tcp())
peer:settimeout(5)
assert(peer:connect("127.0.0.1", port))
peer:settimeout(0)

-- A12-01: the Python owner and the Lua endpoint agree on a private token before
-- any command is accepted.  The token is supplied only through this child's
-- environment and is sent in READY, so the owner can reject an unrelated first
-- peer without ever disclosing the token on the socket.  It is never logged.
local bridge_token = os.getenv("MESEN_MCP_TOKEN")
if not bridge_token or bridge_token == "" then
  peer:send("READY\n")
else
  peer:send("READY\t" .. bridge_token .. "\n")
end
local authenticated = false
local bridge_stopping = false
local allow_writes = os.getenv("MESEN_ALLOW_WRITES") == "1"
local MAX_ACTIVE_TRACES = 8
local MAX_INSTR_TRACES = 8
local MAX_SAVESTATES = 8
local SAVESTATE_MAX_BYTES = 4 * 1024 * 1024
local SAVESTATE_TOTAL_BUDGET = 16 * 1024 * 1024
local saved_state_bytes = 0

local pending = ""
local pressed = {}
local watches = {}
local watch_count = 0
local watch_events = {}
local watch_event_capacity = 256
local watch_events_dropped = 0
local saved_states = {}
local next_state_callback = nil
local frame_advance_pending = nil
local sequence_pending = nil
local reset_pending = false
-- A callback blocked at endFrame is a stable boundary even if the SNES CPU
-- is waiting for NMI. emu.breakExecution() only stops at the next CPU
-- instruction, which may be in the following frame.
local held_end_frame = nil
local trace_pending = nil
local pending_input = nil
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
local json_encode
local take_breakpoint_json
local wait_for_frame_ack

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

-- Reads prefer debugger-safe aliases, but callbacks must observe the live
-- memory region; a *Debug view does not reliably report CPU writes.
local function callback_mem_type(name)
  local value = emu.memType[name]
  if value ~= nil then return value end
  for _, candidate in ipairs(memory_aliases[name] or {}) do
    if not candidate:match("Debug$") then
      value = emu.memType[candidate]
      if value ~= nil then return value end
    end
  end
  return mem_type(name)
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

local function reject_auth()
  if bridge_stopping then return end
  bridge_stopping = true
  send_line("ERR\tbridge authentication failed")
  peer:close()
  error("bridge authentication failed")
end

local function confirm_authentication(line)
  -- A second response or an unexpected reply is never a command.  The token was
  -- already presented in READY and is never accepted as a command payload.
  if authenticated or not bridge_token or bridge_token == "" or line ~= "AUTH_OK" then
    reject_auth()
  end
  authenticated = true
end

-- Handshake: READY carried the token.  The owner acknowledges it before any
-- dispatcher or event callback may act.
peer:settimeout(15)
local auth_line = peer:receive("*l")
peer:settimeout(0)
if not auth_line then reject_auth() end
confirm_authentication(auth_line)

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
    tostring(held_end_frame or emu.getState().frameCount or 0) .. "\t" .. #raw .. "\t" ..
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

local function send_captured_raw(capture, start_frame, frames_advanced, preserve_breakpoints)
  local breakpoint_json = preserve_breakpoints and "" or take_breakpoint_json()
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

-- Instruction-level tracing is a separate, bounded facility.  It uses
-- emu.step(1, emu.stepType.step, cpuType) for execution and never derives an
-- instruction from frame stepping or PC sampling.
local instr_traces = {}
local instr_step_pending = nil

local function instr_step_in_flight()
  return instr_step_pending ~= nil
end

local function instr_cpu_type(name)
  if name == "snes" and emu.cpuType.snes ~= nil then return emu.cpuType.snes, "snes" end
  if name == "spc" and emu.cpuType.spc ~= nil then return emu.cpuType.spc, "spc" end
  return nil
end

-- MesenCE 2.2.1 exposes Debug memory enums, but getMemorySize()/read() only
-- accept the ordinary bus regions.  Translate Debug names and verify that the
-- selected region is actually usable before an instruction trace can start.
local instr_memory_aliases = {snesDebug = "snesMemory", spcDebug = "spcMemory"}

local function instr_supported_memory(name)
  local value = emu.memType and emu.memType[name]
  if value == nil then return nil end
  local ok, size = pcall(emu.getMemorySize, value)
  if ok and type(size) == "number" and size > 0 then return value, name end
  return nil
end

local function instr_memory_type(cpu_name, requested)
  local candidates = {}
  if requested and requested ~= "" then
    candidates[#candidates + 1] = requested
    local alias = instr_memory_aliases[requested]
    if alias then candidates[#candidates + 1] = alias end
  end
  if cpu_name == "snes" then
    candidates[#candidates + 1] = "snesMemory"
  else
    candidates[#candidates + 1] = "spcMemory"
    candidates[#candidates + 1] = "spcRam"
  end
  for _, name in ipairs(candidates) do
    local value, resolved = instr_supported_memory(name)
    if value then return value, resolved end
  end
  return nil
end

local function instr_callback_memory_type(cpu_name)
  local names = cpu_name == "snes" and {"snesMemory"} or {"spcMemory", "spcRam"}
  for _, name in ipairs(names) do
    local value, resolved = instr_supported_memory(name)
    if value then return value, resolved end
  end
  return nil
end

local function instr_capabilities()
  return {
    instruction_step = emu.step ~= nil and emu.stepType ~= nil and emu.stepType.step ~= nil,
    cpu_state = emu.getCpuState ~= nil,
    cycle_count = emu.getCpuCycleCount ~= nil,
    master_clock = emu.getMasterClock ~= nil,
    memory_callback = emu.addMemoryCallback ~= nil and emu.removeMemoryCallback ~= nil
      and emu.callbackType ~= nil and emu.callbackType.read ~= nil
      and emu.callbackType.write ~= nil,
    memory_read = emu.read ~= nil and emu.getMemorySize ~= nil,
  }
end

local function instr_snapshot(ct)
  local state_ok, state = pcall(emu.getCpuState, ct)
  local cycles_ok, cycles = pcall(emu.getCpuCycleCount, ct)
  local clock_ok, clock = pcall(emu.getMasterClock)
  local state_info = emu.getState() or {}
  return {
    state = state_ok and type(state) == "table" and state or nil,
    cycles = cycles_ok and type(cycles) == "number" and cycles or nil,
    master_clock = clock_ok and type(clock) == "number" and clock or nil,
    frame = tonumber(state_info.frameCount) or 0,
  }
end

local function instr_pc(state)
  if type(state) ~= "table" then return nil end
  for _, key in ipairs({"pc", "PC", "P"}) do
    if type(state[key]) == "number" then return state[key] end
  end
  return nil
end

local function instr_read_bytes(pc, memory_type, max_bytes)
  local size_ok, size = pcall(emu.getMemorySize, memory_type)
  if not size_ok or not size or pc < 0 or pc >= size then
    return nil, "PC outside selected memory region"
  end
  local count = math.min(max_bytes, size - pc)
  local values = {}
  for index = 0, count - 1 do
    local ok, value = pcall(emu.read, pc + index, memory_type, false)
    if not ok or type(value) ~= "number" then
      return nil, "emu.read failed at PC offset " .. tostring(index)
    end
    values[#values + 1] = value & 255
  end
  return values, count < max_bytes
end

local function instr_access_handler(trace, access)
  return function(address, value)
    local bucket = trace.pending_accesses
    if not trace.active or not bucket then return end
    local list = bucket[access]
    if not list then return end
    if #list >= trace.max_accesses then
      trace.dropped_accesses = trace.dropped_accesses + 1
      return
    end
    list[#list + 1] = {
      address = address, value = value, memory_type = trace.callback_memory_name,
      attribution = "unattributed", evidence_kind = "emulator_metadata",
      window = "single_instruction_step",
    }
  end
end

local function instr_remove_callbacks(trace)
  for _, callback in ipairs(trace.callbacks or {}) do
    pcall(emu.removeMemoryCallback, callback.reference, callback.callback_type,
      callback.start, callback.last, callback.cpu_type, callback.memory_type)
  end
  trace.callbacks = {}
end

local function instr_summary(trace)
  return {
    trace_id = trace.trace_id, cpu = trace.cpu_name, memory_type = trace.memory_name,
    memory_region_for_bytes = trace.memory_name,
    active = trace.active, event_count = #trace.events, capacity = trace.capacity,
    sequence = trace.sequence, dropped_events = trace.dropped_events,
    dropped_accesses = trace.dropped_accesses, max_accesses = trace.max_accesses,
    max_bytes = trace.max_bytes, start_frame = trace.start_frame,
    backend = trace.backend, limitations = trace.limitations,
  }
end

local function finish_instr_step()
  local pending = instr_step_pending
  if not pending then return false end
  instr_step_pending = nil
  local trace = instr_traces[pending.trace_id]
  if not trace then return false end
  local post = instr_snapshot(pending.ct)
  trace.sequence = trace.sequence + 1
  local overflowed = false
  if #trace.events >= trace.capacity then
    table.remove(trace.events, 1)
    trace.dropped_events = trace.dropped_events + 1
    overflowed = true
  end
  local event = {
    sequence = trace.sequence, cpu = trace.cpu_name, address = pending.pc,
    bytes = pending.bytes, bytes_truncated = pending.bytes_truncated,
    before_state = pending.pre.state, before_cycles = pending.pre.cycles,
    before_frame = pending.pre.frame, before_master_clock = pending.pre.master_clock,
    after_state = post.state, after_cycles = post.cycles,
    after_frame = post.frame, after_master_clock = post.master_clock,
    frame = post.frame, cycle_before = pending.pre.cycles, cycle_after = post.cycles,
    master_clock = post.master_clock,
    reads = pending.pending_accesses.read, writes = pending.pending_accesses.write,
    dropped_accesses = trace.dropped_accesses - pending.dropped_accesses_start,
    step_boundary = pending.boundary, limitations = trace.limitations,
  }
  trace.events[#trace.events + 1] = event
  trace.pending_accesses = nil
  send_json({
    schema = "InstrTraceStep", trace_id = trace.trace_id,
    event = event, event_count = #trace.events,
    dropped_events = trace.dropped_events, capacity = trace.capacity,
    active = trace.active,
    truncated = pending.bytes_truncated or overflowed or event.dropped_accesses > 0,
  })
  return true
end

local function handle_command(name, rest)
  if not authenticated then
    reject_auth()
  end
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
        breakpoint_hits = {}
        breakpoint_hits_dropped = 0
        pending_input = {
          frames = frames, start_frame = held_end_frame or state.frameCount,
          end_frame = true,
        }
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
        frame_advance_pending.retries = 0
        emu.step(frames, emu.stepType.ppuFrame)
      end
    elseif name == "FRAME_SEQUENCE" then
      local frames_text, bundle_text, reads_text = rest:match("^(%d+)\t([01])\t?(.*)$")
      local frames = tonumber(frames_text)
      if not frames or frames < 1 or frames > 300 or sequence_pending or
          frame_advance_pending or trace_pending or pending_input then
        send_line("ERR\tinvalid or overlapping frame sequence")
      else
        local reads = {}
        local valid = true
        for spec in string.gmatch(reads_text or "", "[^;]+") do
          local region, address_text, length_text =
            spec:match("^([%w_]+),(%d+),(%d+)$")
          local memory_type = region and mem_type(region)
          local address, length = tonumber(address_text), tonumber(length_text)
          if not memory_type or not address or not length or length < 1 or
              length > 256 or address + length > emu.getMemorySize(memory_type) or
              #reads >= 16 then
            valid = false
            break
          end
          reads[#reads + 1] = {memory_type = memory_type, address = address, length = length}
        end
        if not valid then
          send_line("ERR\tinvalid frame sequence memory reads")
        else
          release_initial_hold()
          sequence_pending = {
            start_frame = held_end_frame or emu.getState().frameCount, frames = frames,
            count = 0, bundle = bundle_text == "1", reads = reads,
          }
          breakpoint_hits = {}
          breakpoint_hits_dropped = 0
          -- Stop at the target endFrame, not one inputPolled callback later.
          -- Re-arming ppuFrame steps across codeBreak callbacks skips a frame
          -- on MesenCE 2.2.1; this path has one bounded endFrame deadline.
        end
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
          frames = frames, start_frame = held_end_frame or emu.getState().frameCount,
          x = x, y = y, sprite = sprite, samples = {},
        }
        breakpoint_hits = {}
        breakpoint_hits_dropped = 0
      end
    elseif name == "SAVESTATE_CREATE" then
      local state_id = rest
      local state_count = 0
      for _ in pairs(saved_states) do state_count = state_count + 1 end
      if not state_id:match("^s%d+$") or saved_states[state_id] then
        send_line("ERR\tinvalid or duplicate save-state id")
      elseif state_count >= MAX_SAVESTATES then
        send_line("ERR\tat most 8 savestates may be active")
      elseif saved_state_bytes >= SAVESTATE_TOTAL_BUDGET then
        send_line("ERR\tsavestate byte budget exhausted")
      else
        next_state_callback = {kind = "save", state_id = state_id}
        next_state_callback.reference = emu.addMemoryCallback(function()
          local request = next_state_callback
          next_state_callback = nil
          emu.removeMemoryCallback(request.reference, emu.callbackType.exec, 0, 0xFFFFFF,
            default_cpu_type(), mem_type(default_memory_name()))
          local ok, state = pcall(emu.createSavestate)
          if ok and type(state) == "string" then
            if #state > SAVESTATE_MAX_BYTES or
                saved_state_bytes + #state > SAVESTATE_TOTAL_BUDGET then
              send_line("ERR\tsavestate exceeds the bounded byte budget")
              return
            end
            saved_states[request.state_id] = state
            saved_state_bytes = saved_state_bytes + #state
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
            wait_for_frame_ack()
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
            wait_for_frame_ack()
          else
            send_line("ERR\tcould not restore save state")
          end
        end, emu.callbackType.exec, 0, 0xFFFFFF, default_cpu_type(), mem_type(default_memory_name()))
      end
    elseif name == "RELEASE" then
      set_buttons("")
      send_line("OK")
    elseif name == "RELEASE_HOLD" then
      local released = release_initial_hold()
      send_json({released = released, frame = emu.getState().frameCount})
    elseif name == "HOLD_STATUS" then
      send_json({hold_active = initial_hold_active, frame = emu.getState().frameCount})
    elseif name == "STATUS" then
      local state = emu.getState()
      send_line("STATUS\t" .. tostring(held_end_frame or state.frameCount or 0) .. "\t" .. tostring(state.consoleType or "unknown"))
    elseif name == "RUNTIME_INFO" then
      local state = emu.getState()
      local size = emu.getScreenSize()
      local surface = emu.getDrawSurfaceSize(emu.drawSurface.consoleScreen)
      send_json({
        frame = held_end_frame or state.frameCount, console = state.consoleType,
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
      release_initial_hold()
      local ok, err = pcall(emu.reset)
      if ok then
        saved_states = {}
        saved_state_bytes = 0
        -- emu.reset queues a system action. Do not advertise a new frame
        -- until Mesen fires its actual reset event.
        reset_pending = true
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
      local memory_type = memory_name and callback_mem_type(memory_name)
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
        capacity = watch_event_capacity,
      })
    elseif name == "WATCH_DRAIN" then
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
      local drained = watch_events
      local dropped = watch_events_dropped
      watch_events = {}
      watch_events_dropped = 0
      send_json({
        watches = active,
        events = drained,
        dropped_events = dropped,
        drained = #drained,
        capacity = watch_event_capacity,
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
          if frame_advance_pending or sequence_pending or trace_pending or pending_input then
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
      local trace_count = 0
      for _ in pairs(active_traces) do trace_count = trace_count + 1 end
      if not ct then
        send_line("ERR\tunknown CPU type")
      elseif trace_count >= MAX_ACTIVE_TRACES then
        send_line("ERR\tat most 8 active traces may be active")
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
    elseif name == "INSTR_TRACE_START" then
      local id, cpu_name, memory_name, capacity_text, accesses_text, bytes_text =
        rest:match("^([%w_-]+)\t([%w_]+)\t([%w_]*)\t(%d+)\t(%d+)\t(%d+)$")
      local capacity = tonumber(capacity_text)
      local max_accesses = tonumber(accesses_text)
      local max_bytes = tonumber(bytes_text)
      local ct, resolved_cpu
      if id then ct, resolved_cpu = instr_cpu_type(cpu_name) end
      local trace_count = 0
      for _ in pairs(instr_traces) do trace_count = trace_count + 1 end
      local caps = instr_capabilities()
      if not id or not ct then
        send_line("ERR\tunsupported_cpu: instruction tracing supports snes and spc only")
      elseif instr_traces[id] or trace_count >= MAX_INSTR_TRACES then
        send_line("ERR\tat most 8 instruction traces may be active; use a distinct trace id")
      elseif not capacity or capacity < 1 or capacity > 1024 or
          not max_accesses or max_accesses < 0 or max_accesses > 64 or
          not max_bytes or max_bytes < 1 or max_bytes > 8 then
        send_line("ERR\tinvalid instruction trace bounds")
      elseif not caps.instruction_step then
        send_line("ERR\tunsupported_emulator_capability: emu.step(stepType.step) is unavailable")
      elseif not caps.cpu_state or not caps.memory_read then
        send_line("ERR\tunsupported_emulator_capability: CPU state or memory read is unavailable")
      else
        local memory_type, resolved_memory = instr_memory_type(resolved_cpu, memory_name)
        if not memory_type then
          send_line("ERR\tunsupported_emulator_capability: selected instruction memory region is unavailable")
        else
          local limitations = {
            "opcode bytes are emulator memory reads at the pre-step PC, not a static decode",
            "memory callback accesses are unattributed emulator metadata within one step window",
          }
          local trace = {
            trace_id = id, cpu_type = ct, cpu_name = resolved_cpu,
            memory_type = memory_type, memory_name = resolved_memory,
            capacity = capacity, max_accesses = max_accesses, max_bytes = max_bytes,
            events = {}, sequence = 0, dropped_events = 0, dropped_accesses = 0,
            active = true, start_frame = emu.getState().frameCount or 0,
            backend = caps, limitations = limitations, pending_accesses = nil,
            callbacks = {},
          }
          instr_traces[id] = trace
          local callback_memory, callback_name = instr_callback_memory_type(resolved_cpu)
          if caps.memory_callback and callback_memory then
            local size = emu.getMemorySize(callback_memory) or 0
            local last = math.max(0, size - 1)
            trace.callback_memory_name = callback_name
            for _, access in ipairs({"read", "write"}) do
              local callback_type = emu.callbackType[access]
              local ok, reference = pcall(emu.addMemoryCallback,
                instr_access_handler(trace, access), callback_type, 0, last, ct, callback_memory)
              if ok and reference then
                trace.callbacks[#trace.callbacks + 1] = {
                  reference = reference, callback_type = callback_type,
                  start = 0, last = last, cpu_type = ct, memory_type = callback_memory,
                }
              else
                trace.backend.memory_callback = false
                limitations[#limitations + 1] =
                  "memory callback registration for " .. access .. " failed: " .. tostring(reference)
              end
            end
          else
            limitations[#limitations + 1] =
              "memory callbacks are unavailable; reads and writes are empty"
          end
          send_json(instr_summary(trace))
        end
      end
    elseif name == "INSTR_TRACE_STEP" then
      local id = rest
      local trace = instr_traces[id]
      if not trace then
        send_line("ERR\tunknown instruction trace id")
      elseif not trace.active then
        send_line("ERR\tinstruction trace is stopped")
      elseif instr_step_in_flight() then
        send_line("ERR\tan instruction step is already in flight")
      else
        -- Stepping is an execution request: release a pre-first-frame hold so
        -- the one-instruction break can actually be reached.
        release_initial_hold()
        local ct = trace.cpu_type
        local pre = instr_snapshot(ct)
        local pc = instr_pc(pre.state)
        if not pc then
          send_line("ERR\tambiguous_processor_state: PC is unavailable from emu.getCpuState")
        else
          local bytes, truncated = instr_read_bytes(pc, trace.memory_type, trace.max_bytes)
          if not bytes then
            send_line("ERR\t" .. tostring(truncated))
          else
            trace.pending_accesses = {read = {}, write = {}}
            instr_step_pending = {
              trace_id = id, ct = ct, cpu_name = trace.cpu_name, pc = pc,
              bytes = bytes, bytes_truncated = truncated, pre = pre,
              pending_accesses = trace.pending_accesses,
              dropped_accesses_start = trace.dropped_accesses,
              boundary = "return",
            }
            local ok, err = pcall(emu.step, 1, emu.stepType.step, ct)
            if not ok then
              trace.pending_accesses = nil
              instr_step_pending = nil
              send_line("ERR\tinstruction step failed: " .. tostring(err))
            end
            -- emu.step arms a break; the codeBreak callback owns the single
            -- response so pre/post state really surround one executed step.
          end
        end
      end
    elseif name == "INSTR_TRACE_STOP" then
      local id = rest
      local trace = instr_traces[id]
      if not trace then
        send_line("ERR\tunknown instruction trace id")
      else
        trace.active = false
        instr_remove_callbacks(trace)
        local summary = instr_summary(trace)
        instr_traces[id] = nil
        summary.stopped = true
        send_json(summary)
      end
    elseif name == "INSTR_TRACE_STATUS" then
      local id = rest
      local summaries = {}
      if id == "*" or id == "" then
        for _, trace in pairs(instr_traces) do summaries[#summaries + 1] = instr_summary(trace) end
        table.sort(summaries, function(a, b) return a.trace_id < b.trace_id end)
        send_json({schema = "InstrTraceStatus", traces = summaries})
      else
        local trace = instr_traces[id]
        if not trace then
          send_line("ERR\tunknown instruction trace id")
        else
          local summary = instr_summary(trace)
          send_json({schema = "InstrTraceStatus", trace = summary, traces = {summary}})
        end
      end
    elseif name == "INSTR_TRACE_READ" then
      local id, offset_text, limit_text =
        rest:match("^([%w_-]+)\t(%d+)\t(%d+)$")
      local offset = tonumber(offset_text)
      local limit = tonumber(limit_text)
      local trace = id and instr_traces[id]
      if not trace then
        send_line("ERR\tunknown instruction trace id")
      elseif not offset or not limit or offset < 0 or limit < 1 or limit > 256 then
        send_line("ERR\tinvalid instruction trace read window")
      else
        local events = {}
        for index = offset + 1, math.min(#trace.events, offset + limit) do
          events[#events + 1] = trace.events[index]
        end
        send_json({
          schema = "InstrTraceRead", trace_id = id, events = events,
          offset = offset, limit = limit, total = #trace.events,
          dropped_events = trace.dropped_events, active = trace.active,
        })
      end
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
      if not allow_writes then
        send_line("ERR\twrites are disabled by MESEN_ALLOW_WRITES")
      else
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
      end
    elseif name == "CPU_STATE_SET" then
      if not allow_writes then
        send_line("ERR\twrites are disabled by MESEN_ALLOW_WRITES")
      else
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

local held_setup_commands = {
  INPUT_SET = true, INPUT_GET = true, CONSOLE_STATE = true, ROM_INFO = true,
  STATUS = true, HOLD_STATUS = true, RUNTIME_INFO = true, STATE_SUMMARY = true,
  CPU_STATE = true, MEMORY_READ = true, MEMORY_DUMP = true,
  RAW_SCREEN = true, SCREENSHOT = true, GRAPHICS_DUMP = true, SOUND_DUMP = true,
  WATCH_ADD = true, WATCH_LIST = true, WATCH_CLEAR = true, WATCH_DRAIN = true,
  BREAKPOINT_ADD = true, BREAKPOINT_LIST = true, BREAKPOINT_CLEAR = true,
  CDL_START = true, CDL_STOP = true, CDL_SIZE = true, CDL_DUMP = true,
  TRACE_START = true, TRACE_STOP = true, TRACE_LIST = true,
  RESET = true,
}

wait_for_frame_ack = function()
  peer:settimeout(0.5)
  local ack, err = peer:receive("*l")
  while not ack and err == "timeout" do ack, err = peer:receive("*l") end
  peer:settimeout(0)
  while ack and ack ~= "FRAME_ACK" do
    -- Service setup RPCs at the held boundary instead of advancing a frame.
    local name, rest = ack:match("^([^\t]+)\t?(.*)$")
    if name ~= "FRAME_SEQUENCE" and name ~= "TRACE_FRAMES" and name ~= "INPUT" and
        not held_setup_commands[name] then
      send_line("ERR\tcommand requires frame acknowledgement")
    else
      local ok, problem = xpcall(handle_command, debug.traceback, name, rest)
      if not ok then send_line("ERR\tbridge command failed: " .. tostring(problem):gsub("\n", " ")) end
      if (name == "FRAME_SEQUENCE" and sequence_pending) or
          (name == "TRACE_FRAMES" and trace_pending) or
          (name == "INPUT" and pending_input) or reset_pending then
        emu.resume()
        return
      end
    end
    peer:settimeout(0.5)
    ack, err = peer:receive("*l")
    while not ack and err == "timeout" do ack, err = peer:receive("*l") end
    peer:settimeout(0)
  end
  if ack == "FRAME_ACK" then emu.resume() end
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
    -- The token was consumed in READY; any input before AUTH_OK is a protocol
    -- violation, and a replayed token is simply an unknown command.
    if not authenticated then reject_auth() end
    local name, rest = command:match("^([^\t]+)\t?(.*)$")
    local ok, err = xpcall(handle_command, debug.traceback, name, rest)
    if not ok then
      io.stderr:write("A4_LUA_ERROR: " .. tostring(err) .. "\n")
      send_line("ERR\tbridge command failed: " .. tostring(err):gsub("\n", " "))
    end
    return true
  end
  return false
end

local function on_input_polled()
  -- Persistent input latches are applied every poll; bounded controller_input
  -- presses are reapplied until their exact end-frame boundary.
  for _, latch in pairs(input_latches) do
    if latch.subport == 0 then
      emu.setInput(latch.buttons, latch.port)
    else
      emu.setInput(latch.buttons, latch.port, latch.subport)
    end
  end
  process_bridge_command(0)

  -- setInput lasts only until the next inputPolled callback.
  if pending_input then send_input(merged_active_input()) end
end

emu.addEventCallback(on_input_polled, emu.eventType.inputPolled)
emu.addEventCallback(function()
  if reset_pending then
    reset_pending = false
    held_end_frame = emu.getState().frameCount or 0
    send_json({reset = true, frame = held_end_frame})
    wait_for_frame_ack()
    held_end_frame = nil
  end
end, emu.eventType.reset)
emu.addEventCallback(function()
  -- Service bounded setup RPCs before the first frame executes. LuaSocket's
  -- short receive timeout keeps this a deterministic command boundary rather
  -- than a busy wait with wall-clock frame progression.
  while initial_hold_active and not bridge_stopping do
    process_bridge_command(0.05)
  end
end, emu.eventType.startFrame)
emu.addEventCallback(function()
  if pending_input and pending_input.end_frame then
    local input = pending_input
    local frame = (emu.getState().frameCount or 0) + 1
    if frame >= input.start_frame + input.frames then
      pending_input = nil
      set_buttons("")
      held_end_frame = frame
      send_json(with_breakpoints({
        frames_held = input.frames, start_frame = input.start_frame,
        released = true, frame = frame,
      }))
      wait_for_frame_ack()
      held_end_frame = nil
    end
  end
  if sequence_pending then
    local seq = sequence_pending
    local frame = (emu.getState().frameCount or 0) + 1
    if frame < seq.start_frame + seq.count + 1 then
      -- A callback held at endFrame can be entered again for that same
      -- frame when execution resumes. It is not a new frame or artifact.
    elseif frame ~= seq.start_frame + seq.count + 1 then
      seq.error = "non-consecutive end-frame boundary"
      emu.breakExecution()
    elseif seq.count < seq.frames and not seq.error then
      local capture = capture_current_raw(seq.bundle)
      if not capture then
        seq.error = "could not capture end-frame state"
        emu.breakExecution()
      else
        local reads = {}
        for _, spec in ipairs(seq.reads) do
          local hex = {}
          for address = spec.address, spec.address + spec.length - 1 do
            hex[#hex + 1] = string.format("%02x", emu.read(address, spec.memory_type, false))
          end
          reads[#reads + 1] = table.concat(hex)
        end
        -- The end-frame callback is the only place where frame-aligned
        -- memory and pixels are read. Stream each bounded artifact rather
        -- than holding the entire sequence in Lua memory.
        capture.ppu_json = json_encode({scalars = capture.ppu_json, reads = reads})
        capture.frame = frame
        send_captured_raw(capture, frame - 1, 1, true)
        seq.count = seq.count + 1
        if seq.count == seq.frames and #breakpoint_hits == 0 and breakpoint_hits_dropped == 0 then
          sequence_pending = nil
          held_end_frame = frame
          send_json(with_breakpoints({
            sequence_complete = true, frames_captured = seq.count,
            start_frame = seq.start_frame, frame = frame,
          }))
          wait_for_frame_ack()
          held_end_frame = nil
        end
      end
    end
  end
  if trace_pending then
    local sample = trace_pending
    local frame = (emu.getState().frameCount or 0) + 1
    local expected = sample.start_frame + #sample.samples + 1
    if frame > expected then
      sample.error = "non-consecutive trace boundary"
      emu.breakExecution()
    elseif frame == expected then
      local oam = sample.sprite * 4
      sample.samples[#sample.samples + 1] = {
        frame = frame,
        x = emu.read(sample.x, emu.memType.snesWorkRam, false),
        y = emu.read(sample.y, emu.memType.snesWorkRam, false),
        sprite_x = emu.read(oam, emu.memType.snesSpriteRam, false),
        sprite_y = emu.read(oam + 1, emu.memType.snesSpriteRam, false),
      }
      if #sample.samples == sample.frames and
          #breakpoint_hits == 0 and breakpoint_hits_dropped == 0 then
        trace_pending = nil
        held_end_frame = frame
        send_json({
          frames_advanced = sample.frames, start_frame = sample.start_frame,
          frame = frame, samples = sample.samples,
        })
        wait_for_frame_ack()
        held_end_frame = nil
      end
    end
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
      end
  end
end, emu.eventType.endFrame)
emu.addEventCallback(function()
  -- emu.step(1, stepType.step) reports its boundary through codeBreak on some
  -- builds.  Finish exactly one pending instruction step if that is the break
  -- we observe; unrelated bounded operations keep their existing semantics.
  if instr_step_pending then
    instr_step_pending.boundary = "code_break"
    finish_instr_step()
    -- Match frame-step semantics: hold this boundary until the client
    -- acknowledges it, then resume for the next queued request.
    wait_for_frame_ack()
    return
  end
  if pending_input and pending_input.end_frame then
    local input = pending_input
    pending_input = nil
    set_buttons("")
    send_json(with_breakpoints({
      frames_held = input.frames, start_frame = input.start_frame,
      released = false, frame = emu.getState().frameCount,
    }))
    wait_for_frame_ack()
    return
  end
  if sequence_pending then
    local seq = sequence_pending
    sequence_pending = nil
    local at = emu.getState().frameCount or 0
    send_json(with_breakpoints({
      sequence_complete = not seq.error and seq.count == seq.frames and
        at == seq.start_frame + seq.frames,
      frames_captured = seq.count, start_frame = seq.start_frame,
      frame = at, error = seq.error,
    }))
    wait_for_frame_ack()
    return
  end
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
    local state = emu.getState()
    if requested.capture_end_frame then
      local expected_frame = requested.start_frame + requested.frames
      local at = state.frameCount or requested.start_frame
      if last_end_frame_capture and
          last_end_frame_capture.frame == at and
          at == expected_frame then
        frame_advance_pending = nil
        send_captured_raw(last_end_frame_capture, requested.start_frame, requested.frames)
        end_frame_capture = nil
        last_end_frame_capture = nil
        wait_for_frame_ack()
      else
        -- A one-frame PPU step can hit codeBreak before the endFrame event
        -- has been observed. Retry once from the same boundary, advancing
        -- only the remaining frames so we never skip or double-count.
        local remaining = expected_frame - at
        local bp_hit = (#breakpoint_hits > 0) or (breakpoint_hits_dropped > 0)
        if (not bp_hit) and (requested.retries or 0) < 1 and remaining >= 1 and remaining <= 300 and at < expected_frame then
          requested.retries = (requested.retries or 0) + 1
          frame_advance_pending = requested
          emu.step(remaining, emu.stepType.ppuFrame)
          return
        end
        frame_advance_pending = nil
        end_frame_capture = nil
        local last = last_end_frame_capture
        last_end_frame_capture = nil
        send_line("ERR\tno matching end-frame capture for completed step" ..
          " (start=" .. tostring(requested.start_frame) ..
          ", requested=" .. tostring(requested.frames) ..
          ", at_break=" .. tostring(at) ..
          ", last_end=" .. tostring(last and last.frame or "none") .. ")")
        wait_for_frame_ack()
      end
    elseif requested.capture then
      frame_advance_pending = nil
      send_raw_screen(requested.start_frame, requested.frames)
      wait_for_frame_ack()
    else
      frame_advance_pending = nil
      send_json(with_breakpoints({
        frames_advanced = requested.frames,
        start_frame = requested.start_frame,
        frame = state.frameCount,
      }))
      -- Keep the exact step boundary stable until the next request acknowledges.
      wait_for_frame_ack()
    end
  end
end, emu.eventType.codeBreak)
