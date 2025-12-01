import sys
import getopt
import time

import Checksum
import BasicSender

'''
This is a skeleton sender class. Create a fantastic transport protocol here.
'''
class Sender(BasicSender.BasicSender):
    def __init__(self, dest, port, filename, debug=False, sackMode=False):
        super(Sender, self).__init__(dest, port, filename, debug)
        self.sackMode = sackMode
        self.seqno = 0
        self.window_size = 5
        self.base = 0
        self.nextseqno = 0
        self.unacked_packets = {}  # seqno -> (packet, time_sent)
        self.expected_ack = 0
        self.file_data = []
        self.timeout = 0.5  # 500ms
        self.EOF = False
        self.sack_enabled = sackMode

    # Main sending loop.
    def start(self):
        # Read file and split into chunks
        self.read_file()
        
        # Send start packet with initial sequence number 0
        start_packet = self.make_packet('start', 0, "")
        self.unacked_packets[0] = (start_packet, time.time())
        self.send(start_packet)
        self.log("sent: %s" % start_packet)
        
        self.nextseqno = 1
        self.base = 0
        
        # Continue sending the rest of the data
        while self.base < len(self.file_data) or not self.EOF:
            # Receive and handle ACKs
            response = self.receive(timeout=0.001)  # Non-blocking receive
            if response:
                response = response.decode()
                self.log("recv: %s" % response)
                
                if Checksum.validate_checksum(response):
                    msg_type, ack_seqno, data, checksum = self.split_packet(response)
                    
                    if msg_type == 'ack':
                        ack_seqno = int(ack_seqno)
                        self.handle_new_ack(ack_seqno)
                    elif msg_type == 'sack' and self.sack_enabled:
                        # Handle SACK message
                        self.handle_sack(response)
            
            # Send new packets if we have data and window allows
            # Send data packets (starting from sequence number 1)
            while self.nextseqno < len(self.file_data) and self.nextseqno < self.base + self.window_size:
                packet = self.make_packet('data', self.nextseqno, self.file_data[self.nextseqno])
                self.unacked_packets[self.nextseqno] = (packet, time.time())
                self.send(packet)
                self.log("sent: %s" % packet)
                self.nextseqno += 1
            
            # Check for timeouts
            self.check_timeouts()
        
        # Send end packet - use the last sequence number and last data
        if len(self.file_data) > 0:
            end_seqno = len(self.file_data) - 1
            end_packet = self.make_packet('end', end_seqno, self.file_data[end_seqno])
        else:
            # If no data, send end with sequence 0
            end_packet = self.make_packet('end', 0, "")
        
        self.send(end_packet)
        self.log("sent: %s" % end_packet)
        
        # Wait for final ACK
        while not self.EOF:
            response = self.receive(timeout=0.001)
            if response:
                response = response.decode()
                self.log("recv: %s" % response)
                
                if Checksum.validate_checksum(response):
                    msg_type, ack_seqno, data, checksum = self.split_packet(response)
                    
                    if msg_type == 'ack':
                        ack_seqno = int(ack_seqno)
                        self.handle_new_ack(ack_seqno)
                    elif msg_type == 'sack' and self.sack_enabled:
                        self.handle_sack(response)
            
            self.check_timeouts()

    def read_file(self):
        # Read the entire file and split into chunks of appropriate size
        # Max RUDP packet size is 1472 bytes, so we need to account for headers
        # Format: type|seqno|data|checksum
        # Header size is roughly: type(5) + seqno(10) + | separators(2) + checksum(10) = ~27 bytes
        # So we can use ~1445 bytes for data
        chunk_size = 1400  # Conservative value to account for headers
        
        file_content = self.infile.read()
        if len(file_content) == 0:
            self.file_data = [""]
        else:
            # Split file into chunks
            self.file_data = []
            for i in range(0, len(file_content), chunk_size):
                self.file_data.append(file_content[i:i+chunk_size])
        
        # Close the input file after reading
        self.infile.close()

    def handle_new_ack(self, ack):
        self.log("Received new ACK: %d" % ack)
        # Update base (sliding window)
        if ack > self.base:
            # Remove all packets up to the ack number from unacked_packets
            seqs_to_remove = []
            for seq in self.unacked_packets:
                if seq < ack:
                    seqs_to_remove.append(seq)
            
            for seq in seqs_to_remove:
                if seq in self.unacked_packets:
                    del self.unacked_packets[seq]
            
            self.base = ack
            
            # Check if we're done
            if self.base >= len(self.file_data) and len(self.unacked_packets) == 0:
                self.EOF = True

    def handle_dup_ack(self, ack):
        self.log("Received duplicate ACK: %d" % ack)
        # For Go-Back-N, duplicate ACKs don't trigger immediate action like in TCP
        # We just wait for timeout to retransmit
        pass

    def handle_sack(self, response):
        self.log("Received SACK: %s" % response)
        # Parse SACK message: sack|cum_ack;sack1,sack2,sack3,...|checksum
        msg_type, seq_part, data, checksum = self.split_packet(response)
        
        # Extract cumulative ACK and SACK list
        parts = seq_part.split(';')
        cum_ack = int(parts[0])
        
        if len(parts) > 1 and parts[1]:
            sack_list = [int(x) for x in parts[1].split(',') if x]
        else:
            sack_list = []
        
        self.log("Cumulative ACK: %d, SACK list: %s" % (cum_ack, sack_list))
        
        # Handle cumulative ACK (same as regular ACK)
        if cum_ack > self.base:
            seqs_to_remove = []
            for seq in self.unacked_packets:
                if seq < cum_ack:
                    seqs_to_remove.append(seq)
            
            for seq in seqs_to_remove:
                if seq in self.unacked_packets:
                    del self.unacked_packets[seq]
            
            self.base = cum_ack
        
        # Handle individual SACKs - remove them from unacked_packets
        for sack_seq in sack_list:
            if sack_seq in self.unacked_packets:
                del self.unacked_packets[sack_seq]
                self.log("Removed SACKed packet: %d" % sack_seq)
        
        # Check if we're done
        if self.base >= len(self.file_data):
            self.EOF = True

    def handle_timeout(self):
        # Retransmit all unacked packets
        self.log("Timeout occurred, retransmitting unacked packets")
        for seqno, (packet, time_sent) in self.unacked_packets.items():
            self.send(packet)
            self.unacked_packets[seqno] = (packet, time.time())
            self.log("Retransmitting: %s" % packet)

    def check_timeouts(self):
        current_time = time.time()
        timed_out = []
        
        for seqno, (packet, time_sent) in self.unacked_packets.items():
            if current_time - time_sent > self.timeout:
                timed_out.append(seqno)
        
        if timed_out:
            self.handle_timeout()

    def log(self, msg):
        if self.debug:
            print(msg)


'''
This will be run if you run this script from the command line. You should not
change any of this; the grader may rely on the behavior here to test your
submission.
'''
if __name__ == "__main__":
    def usage():
        print("RUDP Sender")
        print("-f FILE | --file=FILE The file to transfer; if empty reads from STDIN")
        print("-p PORT | --port=PORT The destination port, defaults to 33122")
        print("-a ADDRESS | --address=ADDRESS The receiver address or hostname, defaults to localhost")
        print("-d | --debug Print debug messages")
        print("-h | --help Print this usage message")
        print("-k | --sack Enable selective acknowledgement mode")

    try:
        opts, args = getopt.getopt(sys.argv[1:],
                               "f:p:a:dk", ["file=", "port=", "address=", "debug=", "sack"])
    except:
        usage()
        exit()

    port = 33122
    dest = "localhost"
    filename = None
    debug = False
    sackMode = False

    for o,a in opts:
        if o in ("-f", "--file="):
            filename = a
        elif o in ("-p", "--port="):
            port = int(a)
        elif o in ("-a", "--address="):
            dest = a
        elif o in ("-d", "--debug"):
            debug = True
        elif o in ("-k", "--sack"):
            sackMode = True

    s = Sender(dest, port, filename, debug, sackMode)
    try:
        s.start()
    except (KeyboardInterrupt, SystemExit):
        exit()
