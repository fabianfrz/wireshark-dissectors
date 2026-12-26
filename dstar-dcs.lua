local dcs_proto = Proto("dcs", "D-STAR DCS Reflector Protocol")

-- Control & Session Fields
local f_pkt_type     = ProtoField.string("dcs.pkt_type", "Packet Type")
local f_client_call  = ProtoField.string("dcs.client_call", "Client Callsign")
local f_client_mod   = ProtoField.string("dcs.client_mod", "Client Module")
local f_refl_call    = ProtoField.string("dcs.refl_call", "Reflector Callsign")
local f_refl_mod     = ProtoField.string("dcs.refl_mod", "Reflector Module")
local f_conn_status  = ProtoField.string("dcs.status", "Connection Status")
local f_client_info  = ProtoField.string("dcs.client_info", "Client Info / Description")

-- Voice / Data (100-byte "0001") Fields
local f_magic        = ProtoField.string("dcs.magic", "Magic Header")
local f_flags        = ProtoField.bytes("dcs.flags", "D-STAR Radio Flags")

-- Flag 1 Bitfields (Byte 4)
local flag1_type_vals = { [0] = "Voice", [1] = "Data" }
local flag1_rpt_vals  = { [0] = "Direct (Simplex)", [1] = "Repeater" }
local flag1_irq_vals  = { [0] = "No Interrupt", [1] = "Interrupt" }
local flag1_ctrl_vals = {
    [0] = "Normal",
    [1] = "Reserved (0x1)",
    [2] = "Reserved (0x2)",
    [3] = "Reserved (0x3)",
    [4] = "Reserved (0x4)",
    [5] = "Reserved (0x5)",
    [6] = "Repeater Control",
    [7] = "Auto Reply / Busy / Ack / Error"
}
local flag1_emer_vals = { [0] = "Normal", [1] = "Emergency (EMR)" }

local f_flag1        = ProtoField.uint8("dcs.flag1", "Flag 1 (Control / Mode)", base.HEX)
local f_f1_type      = ProtoField.uint8("dcs.flag1.type", "Communication Type", base.DEC, flag1_type_vals, 0x80)
local f_f1_rpt       = ProtoField.uint8("dcs.flag1.repeater", "Repeater Flag", base.DEC, flag1_rpt_vals, 0x40)
local f_f1_irq       = ProtoField.uint8("dcs.flag1.interrupt", "Interrupt Signal", base.DEC, flag1_irq_vals, 0x20)
local f_f1_ctrl      = ProtoField.uint8("dcs.flag1.control", "Control Code", base.DEC, flag1_ctrl_vals, 0x1C)
local f_f1_emer      = ProtoField.uint8("dcs.flag1.emergency", "Emergency Flag", base.DEC, flag1_emer_vals, 0x02)
local f_f1_rsvd      = ProtoField.uint8("dcs.flag1.reserved", "Reserved Bit", base.DEC, nil, 0x01)

-- Flag 2 & Flag 3 (Bytes 5 & 6)
local f_flag2        = ProtoField.uint8("dcs.flag2", "Flag 2 (Reserved)", base.HEX)
local f_flag3        = ProtoField.uint8("dcs.flag3", "Flag 3 (System / Version)", base.HEX)

-- Remaining Voice / Data Fields
local f_rpt2         = ProtoField.string("dcs.rpt2", "RPT2 (Destination Gateway)")
local f_rpt1         = ProtoField.string("dcs.rpt1", "RPT1 (Departure Repeater)")
local f_urcall       = ProtoField.string("dcs.urcall", "URCALL (Destination)")
local f_mycall       = ProtoField.string("dcs.mycall", "MYCALL (Originator)")
local f_mycall2      = ProtoField.string("dcs.mycall2", "MYCALL Suffix")
local f_stream_id    = ProtoField.uint16("dcs.stream_id", "Stream ID", base.HEX)
local f_seq          = ProtoField.uint8("dcs.seq", "Sequence Number (mod 21)", base.DEC, nil, 0x1F)
local f_eot          = ProtoField.bool("dcs.eot", "End of Transmission (EOT)", 8, nil, 0x40)
local f_ambe         = ProtoField.bytes("dcs.ambe", "AMBE Voice Payload (72-bit)")

-- Slow Data & Reassembled Fields
local f_slowdata     = ProtoField.bytes("dcs.slowdata", "Slow Data Raw (24-bit)")
local f_sd_clear     = ProtoField.bytes("dcs.slowdata.descrambled", "Descrambled Bytes (XOR 70:4F:93)")
local f_sd_type      = ProtoField.string("dcs.slowdata.type", "Slow Data Block Type")
local f_sd_ascii     = ProtoField.string("dcs.slowdata.ascii", "Frame ASCII Characters")
local f_sd_reass_txt = ProtoField.string("dcs.slowdata.reassembled_text", "Reassembled 20-Char Text")
local f_sd_reass_gps = ProtoField.string("dcs.slowdata.reassembled_gps", "Reassembled GPS / D-PRS")

local f_frame_cnt    = ProtoField.uint24("dcs.frame_cnt", "24-bit Frame Counter", base.DEC)
local f_frame_type   = ProtoField.uint8("dcs.frame_type", "Frame Type", base.HEX)
local f_text_msg     = ProtoField.string("dcs.text", "20-Char Text / GPS (Direct)")
local f_reserved     = ProtoField.bytes("dcs.reserved", "Reserved / Padding")

dcs_proto.fields = {
    f_pkt_type, f_client_call, f_client_mod, f_refl_call, f_refl_mod,
    f_conn_status, f_client_info, f_magic, f_flags,
    f_flag1, f_f1_type, f_f1_rpt, f_f1_irq, f_f1_ctrl, f_f1_emer, f_f1_rsvd,
    f_flag2, f_flag3,
    f_rpt2, f_rpt1, f_urcall, f_mycall, f_mycall2, f_stream_id, f_seq, f_eot,
    f_ambe, f_slowdata, f_sd_clear, f_sd_type, f_sd_ascii,
    f_sd_reass_txt, f_sd_reass_gps,
    f_frame_cnt, f_frame_type, f_text_msg, f_reserved
}

-- Stream tracking tables (keyed by Stream ID, cached by pinfo.number)
local stream_states = {}
local packet_results = {}

function dcs_proto.init()
    stream_states = {}
    packet_results = {}
end

local function trim(s)
    return (s:gsub("%z", ""):match("^%s*(.-)%s*$"))
end

local function to_printable_ascii(bytes)
    local out = {}
    for i = 1, #bytes do
        local b = bytes[i]
        if b >= 0x20 and b <= 0x7E then
            out[#out + 1] = string.char(b)
        elseif b ~= 0x66 and b ~= 0x00 then
            out[#out + 1] = "."
        end
    end
    return table.concat(out)
end

local function decode_slowdata_type(b0)
    local hi = bit.rshift(b0, 4)
    local lo = bit.band(b0, 0x0F)
    if hi == 0x3 then
        return string.format("GPS / D-PRS Data (%d bytes)", lo)
    elseif hi == 0x4 then
        return string.format("20-Char Text Message (Block %d)", lo)
    elseif hi == 0x5 then
        return string.format("Header Relay (%d bytes)", lo)
    elseif hi == 0x6 and lo == 0x6 then
        return "Filler / Idle (0x66)"
    elseif hi == 0xC then
        return string.format("Code Squelch (%d bytes)", lo)
    else
        return string.format("Unknown / Payload (0x%02X)", b0)
    end
end

-- Stateful 1st-pass reassembler (runs once per packet when !pinfo.visited)
local function process_slowdata_stream(stream_id, seq_num, is_eot, d0, d1, d2)
    local st = stream_states[stream_id]
    if not st then
        st = {
            pending_hi = nil,
            pending_lo = nil,
            pending_bytes = {},
            text_blocks = { [0] = nil, [1] = nil, [2] = nil, [3] = nil },
            gps_buf = ""
        }
        stream_states[stream_id] = st
    end

    local res = { text = nil, gps = nil }

    if seq_num == 0 or is_eot then
        -- Flush partial GPS buffer on EOT if present
        if is_eot and #st.gps_buf > 0 then
            res.gps = st.gps_buf
            st.gps_buf = ""
        end
        st.pending_hi = nil
        return res
    end

    if (seq_num % 2) == 1 then
        -- Odd frame: starts a new 5-byte slow-data block
        st.pending_hi = bit.rshift(d0, 4)
        st.pending_lo = bit.band(d0, 0x0F)
        st.pending_bytes = { d1, d2 }
    elseif st.pending_hi ~= nil then
        -- Even frame: completes the 5-byte block (up to 5 payload bytes)
        local block = { st.pending_bytes[1], st.pending_bytes[2], d0, d1, d2 }
        local hi = st.pending_hi
        local lo = st.pending_lo
        st.pending_hi = nil

        if hi == 0x4 and lo <= 3 then
            -- 20-char text message (4 blocks of 5 chars = 20 chars)
            local chars = {}
            for i = 1, 5 do
                local b = block[i]
                chars[i] = (b >= 0x20 and b <= 0x7E) and string.char(b) or " "
            end
            st.text_blocks[lo] = table.concat(chars)

            -- When block 3 arrives (or all 4 blocks are populated), emit full 20-char string
            if lo == 3 and st.text_blocks[0] and st.text_blocks[1] and st.text_blocks[2] then
                res.text = st.text_blocks[0] .. st.text_blocks[1] .. st.text_blocks[2] .. st.text_blocks[3]
            end

        elseif hi == 0x3 and lo >= 1 and lo <= 5 then
            -- GPS / D-PRS chunk (lo specifies valid payload byte count 1..5)
            local chunk = {}
            for i = 1, lo do
                local b = block[i]
                if b == 0x0D or b == 0x0A then
                    -- CR/LF marks the end of an NMEA or D-PRS line
                    st.gps_buf = st.gps_buf .. table.concat(chunk)
                    if #st.gps_buf > 0 then
                        res.gps = st.gps_buf
                        st.gps_buf = ""
                    end
                    chunk = {}
                elseif b >= 0x20 and b <= 0x7E then
                    chunk[#chunk + 1] = string.char(b)
                end
            end
            if #chunk > 0 then
                st.gps_buf = st.gps_buf .. table.concat(chunk)
            end
        end
    end

    return res
end

function dcs_proto.dissector(buffer, pinfo, tree)
    local len = buffer:len()
    if len == 0 then return end

    pinfo.cols.protocol = "DCS"
    local subtree = tree:add(dcs_proto, buffer(), "D-STAR DCS Protocol Data")

    -- 1. Voice / Data Frame (100 bytes starting with "0001")
    if len == 100 and buffer(0, 4):string() == "0001" then
        local mycall = trim(buffer(31, 8):string())
        local urcall = trim(buffer(23, 8):string())
        local stream_id = buffer(43, 2):uint()
        local seq_raw = buffer(45, 1):uint()
        local seq_num = bit.band(seq_raw, 0x1F)
        local is_eot = bit.band(seq_raw, 0x40) ~= 0

        subtree:add(f_pkt_type, "Voice / Data Frame")
        subtree:add(f_magic, buffer(0, 4))

        -- Expandable D-STAR Flags Tree
        local flags_tree = subtree:add(f_flags, buffer(4, 3))
        local f1_tree = flags_tree:add(f_flag1, buffer(4, 1))
        f1_tree:add(f_f1_type, buffer(4, 1))
        f1_tree:add(f_f1_rpt,  buffer(4, 1))
        f1_tree:add(f_f1_irq,  buffer(4, 1))
        f1_tree:add(f_f1_ctrl, buffer(4, 1))
        f1_tree:add(f_f1_emer, buffer(4, 1))
        f1_tree:add(f_f1_rsvd, buffer(4, 1))
        flags_tree:add(f_flag2, buffer(5, 1))
        flags_tree:add(f_flag3, buffer(6, 1))

        subtree:add(f_rpt2, buffer(7, 8))
        subtree:add(f_rpt1, buffer(15, 8))
		subtree:add(f_urcall, buffer(23, 8))
		subtree:add(f_mycall, buffer(31, 8))
		subtree:add(f_mycall2, buffer(39, 4))
		subtree:add(f_stream_id, buffer(43, 2))
		subtree:add(f_seq, buffer(45, 1))
		subtree:add(f_eot, buffer(45, 1))
		subtree:add(f_ambe, buffer(46, 9))
		-- Slow Data Tree + XOR Descrambling + Stream Reassembly
		local sd_raw = buffer(55, 3)
		local sd_tree = subtree:add(f_slowdata, sd_raw)
		local r0, r1, r2 = sd_raw(0, 1):uint(), sd_raw(1, 1):uint(), sd_raw(2, 1):uint()
		local d0, d1, d2 = bit.bxor(r0, 0x70), bit.bxor(r1, 0x4F), bit.bxor(r2, 0x93)
		if not pinfo.visited then
			packet_results[pinfo.number] = process_slowdata_stream(stream_id, seq_num, is_eot, d0, d1, d2)
		end
		local reass = packet_results[pinfo.number]
		if seq_num == 0 then
			sd_tree:add(f_sd_type, string.format("Frame Sync (0x%02X 0x%02X 0x%02X)", r0, r1, r2))
		elseif is_eot then
			sd_tree:add(f_sd_type, "End-of-Transmission (EOT) Pattern")
		else
			local hex_str = string.format("%02x%02x%02x", d0, d1, d2)
			local clear_tvb = ByteArray.new(hex_str):tvb("Descrambled Slow Data")
				sd_tree:add(f_sd_clear, clear_tvb(0, 3))
			if (seq_num % 2) == 1 then
				sd_tree:add(f_sd_type, decode_slowdata_type(d0))
				sd_tree:add(f_sd_ascii, to_printable_ascii({ d1, d2 }))
			else
				sd_tree:add(f_sd_type, "Payload Continuation (Even Frame)")
				sd_tree:add(f_sd_ascii, to_printable_ascii({ d0, d1, d2 }))
			end
		end
		-- Attach reassembled payload when completed on this packet
		local info_suffix = is_eot and " (EOT)" or ""
		if reass and reass.text then
			local item = sd_tree:add(f_sd_reass_txt, reass.text)
			item:set_generated()
			info_suffix = info_suffix .. string.format(" [Text: %s]", trim(reass.text))
		end
		if reass and reass.gps then
			local item = sd_tree:add(f_sd_reass_gps, reass.gps)
			item:set_generated()
			info_suffix = info_suffix .. string.format(" [GPS: %s]", reass.gps)
		end
		pinfo.cols.info = string.format("Voice [Stream 0x%04X] %s -> %s%s",
		stream_id, mycall, urcall, info_suffix)
		subtree:add_le(f_frame_cnt, buffer(58, 3))
		subtree:add(f_frame_type, buffer(61, 1))
		subtree:add(f_text_msg, buffer(62, 20))
		subtree:add(f_reserved, buffer(82, 18))
	-- 2. Connect Request (519 bytes)
	elseif len == 519 then
		local client = trim(buffer(0, 8):string())
		local refl = trim(buffer(14, 8):string())
		local rmod = buffer(8, 1):string()
		subtree:add(f_pkt_type, "Connect Request")
		pinfo.cols.info = string.format("Connect Request: %s -> %s %s", client, refl, rmod)
		subtree:add(f_client_call, buffer(0, 8))
		subtree:add(f_refl_mod, buffer(8, 1))
		subtree:add(f_client_mod, buffer(9, 1))
		subtree:add(f_refl_call, buffer(14, 8))
	subtree:add(f_client_info, buffer(22, 497))
	-- 3. Connect Reply (14 bytes)
	elseif len == 14 then
		local client = trim(buffer(0, 8):string())
		local status = buffer(10, 3):string()
		subtree:add(f_pkt_type, "Connect Reply")
		pinfo.cols.info = string.format("Connect Reply (%s): %s", status, client)
		subtree:add(f_client_call, buffer(0, 8))
		subtree:add(f_client_mod, buffer(8, 1))
		subtree:add(f_refl_mod, buffer(9, 1))
		subtree:add(f_conn_status, buffer(10, 3))
	-- 4. Disconnect Request (19 bytes)
	elseif len == 19 then
		local client = trim(buffer(0, 8):string())
		local refl = trim(buffer(11, 8):string())
		subtree:add(f_pkt_type, "Disconnect Request")
		pinfo.cols.info = string.format("Disconnect: %s from %s", client, refl)
		subtree:add(f_client_call, buffer(0, 8))
		subtree:add(f_refl_mod, buffer(8, 1))
		subtree:add(f_client_mod, buffer(9, 1))
		subtree:add(f_refl_call, buffer(11, 8))
		-- 5. Keepalive Client -> Reflector (22 bytes)
	elseif len == 22 then
		local client = trim(buffer(0, 8):string())
		local refl = trim(buffer(9, 8):string())
		subtree:add(f_pkt_type, "Keepalive (Client -> Reflector)")
		pinfo.cols.info = string.format("Keepalive: %s -> %s", client, refl)
		subtree:add(f_client_call, buffer(0, 8))
		subtree:add(f_refl_call, buffer(9, 8))
	-- 6. Keepalive Reflector -> Client (17 bytes)
	elseif len == 17 then
		local refl = trim(buffer(0, 8):string())
		local client = trim(buffer(9, 8):string())
		subtree:add(f_pkt_type, "Keepalive (Reflector -> Client)")
		pinfo.cols.info = string.format("Keepalive: %s -> %s", refl, client)
		subtree:add(f_refl_call, buffer(0, 8))
		subtree:add(f_client_call, buffer(9, 8))
	-- 7. Keepalive Reflector -> Client (17 bytes)
	elseif len == 9 then
		local refl = trim(buffer(0, 8):string())
		subtree:add(f_pkt_type, "Keepalive (Reflector -> Client)")
		pinfo.cols.info = string.format("Keepalive: %s", refl, client)
		subtree:add(f_refl_call, buffer(0, 8))
	else
		subtree:add(f_pkt_type, string.format("Unknown DCS Packet (%d bytes)", len))
		pinfo.cols.info = string.format("Unknown (%d bytes)", len)
	end
end
local udp_port = DissectorTable.get("udp.port")
udp_port:add(30051, dcs_proto)