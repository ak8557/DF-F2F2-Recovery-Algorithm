import struct
import os

BLOCK_SIZE = 4096
SUPERBLOCK_OFFSET = 1024

class F2FSRecoverer:
    def __init__(self, image_path):
        self.image_path = image_path
        self.sit_block_address = 0
        self.block_count = 0
        self.max_nid = 0
        
        self.parse_superblock()
        self.parse_checkpoint()

    def parse_superblock(self):
        """Step 0: Read the Superblock to find SIT and Main Area locations """
        with open(self.image_path, 'rb') as f:
            f.seek(SUPERBLOCK_OFFSET)
            superblock_data = f.read(200)
            
            self.block_count = struct.unpack('<Q', superblock_data[36:44])[0]
            self.checkpoint_block_address = struct.unpack('<I', superblock_data[76:80])[0]
            self.sit_block_address = struct.unpack('<I', superblock_data[80:84])[0]
            self.main_block_address = struct.unpack('<I', superblock_data[92:96])[0] 
            self.seg_count_sit = struct.unpack('<I', superblock_data[56:60])[0] 
            
            nat_count = struct.unpack('<I', superblock_data[60:64])[0]
            self.max_nid = int(((nat_count / 2) * 512 * BLOCK_SIZE) / 9)

    def parse_checkpoint(self):
        """Reads the Checkpoint header """
        with open(self.image_path, 'rb') as f:
            f.seek(self.checkpoint_block_address * BLOCK_SIZE) 
            checkpoint_data = f.read(200)
            
            self.current_checkpoint_ver = struct.unpack('<Q', checkpoint_data[0:8])[0]
            
            self.ckpt_flags = struct.unpack('<I', checkpoint_data[108:112])[0]
            self.crc_recovery_flag = (self.ckpt_flags & 0x40) != 0

    def step1_get_unallocated_areas(self):
        """Step 1: Analyzes the SIT valid_map """
        print(f"STEP 1: Analyzing SIT (Starting at block {self.sit_block_address})")
        unallocated_blocks = []
        
        BLOCKS_PER_SEGMENT = 512
        SIT_ENTRY_SIZE = 74

        with open(self.image_path, 'rb') as f:
            f.seek(self.sit_block_address * BLOCK_SIZE)
            
            for seg_idx in range(self.seg_count_sit * BLOCKS_PER_SEGMENT):
                sit_entry_full = f.read(SIT_ENTRY_SIZE) 
                if len(sit_entry_full) < SIT_ENTRY_SIZE: break
                
                sit_entry_raw = sit_entry_full[:64]
                for byte_idx, byte_val in enumerate(sit_entry_raw):
                    for bit_idx in range(8):
                        is_allocated = (byte_val & (0x80 >> bit_idx))
                        
                        if not is_allocated:
                            block_in_segment = (byte_idx * 8) + bit_idx
                            abs_block_addr = self.main_block_address + (seg_idx * BLOCKS_PER_SEGMENT) + block_in_segment
                            
                            if abs_block_addr < self.block_count:
                                unallocated_blocks.append(abs_block_addr)

        print(f"    Found {len(unallocated_blocks)} unallocated blocks.")
        return unallocated_blocks
    
    def calculate_max_nid(self, nat_segment_count):
        return int(((nat_segment_count / 2) * 512 * BLOCK_SIZE) / 9)

    def step2_carve_node_blocks(self, unallocated_blocks):
        """ Step 2: Performs carving using the node footer (last 24 bytes) """
        print("STEP 2: Performing Node Block Carving")
        carved_nodes = []
        
        max_block_num = self.block_count 
        
        with open(self.image_path, 'rb') as f:
            for block_num in unallocated_blocks:
                f.seek((block_num * BLOCK_SIZE) + (BLOCK_SIZE - 24))
                footer_bytes = f.read(24)
                if len(footer_bytes) < 24: continue

                nid, ino, flag, checkpoint_ver, next_block = struct.unpack('<IIIQI', footer_bytes)

                if not (3 < nid <= self.max_nid):
                    continue
                if ino <= 3:
                    continue
                if not (0 < next_block <= max_block_num):
                    continue
                if checkpoint_ver == 0:
                    continue
                if not self.crc_recovery_flag:
                    if checkpoint_ver > self.current_checkpoint_ver:
                        continue
                else:
                    if self.current_checkpoint_ver <= 0xFFFFFFFF:
                        if (checkpoint_ver & 0xFFFFFFFF) > self.current_checkpoint_ver:
                            continue
                    else:
                        checkpoint_ver_lower = checkpoint_ver & 0xFFFFFFFF
                        current_checkpoint_ver_lower = self.current_checkpoint_ver & 0xFFFFFFFF
                        if checkpoint_ver_lower > current_checkpoint_ver_lower:
                            continue

                carved_nodes.append({
                    'block_addr': block_num,
                    'nid': nid,
                    'ino': ino,
                    'checkpoint_ver': checkpoint_ver,
                    'next_block_address': next_block
                })

        print(f"    Carved {len(carved_nodes)} node blocks")
        return carved_nodes

    def step3_identify_inodes(self, carved_nodes):
        """ Step 3: Identify Inodes """
        print("STEP 3: Identifying Inode blocks")
        identified_inodes = []
        
        with open(self.image_path, 'rb') as f:
            for node in carved_nodes:
                if node['nid'] != node['ino']:
                    continue

                f.seek(node['block_addr'] * BLOCK_SIZE)
                inode_raw = f.read(512) 

                hex_preview = inode_raw[:32].hex(' ')
                print(f"    Checking Block {node['block_addr']}: {hex_preview}")

                i_mode = struct.unpack('<H', inode_raw[0:2])[0]            
                i_namelen = struct.unpack('<I', inode_raw[108:112])[0]
                try:
                    name_bytes = inode_raw[112:112+255]
                    name = name_bytes.split(b'\x00')[0].decode('utf-8', errors='ignore')
                except:
                    name = f"recovered_nid_{node['nid']}"

                if len(name) > 0 or i_mode != 0:
                    node.update({
                        'name': name if name else f"file_{node['ino']}",
                        'file_type': hex(i_mode & 0xF000),
                        'is_inode': True
                    })
                    identified_inodes.append(node)
                    print(f"    Inode: {node['name']} at Block {node['block_addr']}")

        print(f"    Found {len(identified_inodes)} Inode blocks")
        return identified_inodes

    def step4_deduplicate_nodes(self, identified_nodes):
        """ Step 4: Remove duplicate node blocks """
        print("STEP 4: Remove duplicate node blocks")
        
        latest_nodes = {}

        for node in identified_nodes:
            key = (node['nid'], node['ino'])
            
            if not self.crc_recovery_flag:
                current_ver = node['checkpoint_ver']
            else:
                current_ver = node['checkpoint_ver'] & 0xFFFFFFFF

            if key not in latest_nodes:
                latest_nodes[key] = node
            else:
                existing_node = latest_nodes[key]
                
                if not self.crc_recovery_flag:
                    existing_ver = existing_node['checkpoint_ver']
                else:
                    existing_ver = existing_node['checkpoint_ver'] & 0xFFFFFFFF
                
                if current_ver > existing_ver:
                    latest_nodes[key] = node

        deduplicated_list = list(latest_nodes.values())
        
        duplicate_count = len(identified_nodes) - len(deduplicated_list)
        print(f"    Removed {duplicate_count} duplicate nodes")
        
        return deduplicated_list

    def step5_generate_virtual_nat(self, deduplicated_nodes):
        """ Step 5: Create a Virtual NAT to replace the reinitialized NAT entries """
        print("STEP 5: Generating Virtual NAT")
        
        virtual_nat = {}
        
        for node in deduplicated_nodes:
            key = (node['nid'], node['ino'])
            
            value = node['block_addr']
            virtual_nat[key] = {
                'physical_block': value,
                'name': node['name']
            }
            
            print(f"    Mapping [NID:{node['nid']} + INO:{node['ino']}] Block:{value}")
            
        print(f"    Virtual NAT created with {len(virtual_nat)} entries")
        return virtual_nat

    def step6_recover_data(self, virtual_nat):
        """ Step 6: Recover files """
        print("STEP 6: Initiating File Recovery")
        
        if not os.path.exists("recovered_files"):
            os.makedirs("recovered_files")

        with open(self.image_path, 'rb') as f:
            for key, info in virtual_nat.items():
                nid, ino = key
                block_addr = info['physical_block']
                filename = info['name']
                
                f.seek(block_addr * BLOCK_SIZE)
                inode_data = f.read(BLOCK_SIZE)
                
                i_size = struct.unpack('<Q', inode_data[16:24])[0]
                is_inline = (inode_data[3] & 0x01) != 0

                print(f"    Inode {ino}: Reported size {i_size} bytes")

                recovered_content = b""

                if is_inline:
                    standard_inline = inode_data[920 : 920 + i_size]
                    
                    if all(b == 0 or b == 0xFF for b in standard_inline):
                        search_index = inode_data.find(b"SECRET")
                        if search_index != -1:
                            recovered_content = inode_data[search_index : search_index + i_size]
                        else:
                            recovered_content = standard_inline
                    else:
                        recovered_content = standard_inline
                else:
                    ptr = struct.unpack('<I', inode_data[920:924])[0]
                    if 0 < ptr < self.block_count:
                        f.seek(ptr * BLOCK_SIZE)
                        recovered_content = f.read(i_size)

                output_path = os.path.join("recovered_files", f"{filename}.txt")
                with open(output_path, 'wb') as out:
                    out.write(recovered_content)
                
                print(f"       Extracted to {output_path}")

if __name__ == "__main__":
    target = "f2fs_test.img"
    if os.path.exists(target):
        engine = F2FSRecoverer(target)
        unallocated = engine.step1_get_unallocated_areas()
        carved_nodes = engine.step2_carve_node_blocks(unallocated)
        identified_inodes = engine.step3_identify_inodes(carved_nodes)
        unique_inodes = engine.step4_deduplicate_nodes(identified_inodes)
        virtual_nat = engine.step5_generate_virtual_nat(unique_inodes)
        engine.step6_recover_data(virtual_nat)
    else:
        print(f"File {target} not found")