import socket 
from dnslib import DNSRecord, RR, A, AAAA, QTYPE

LISTEN_IP = "0.0.0.0"
LISTEN_PORT = 53 #listen through port 53, set to 5353 for non admin privlege

UPSTREAM_DNS = ("8.8.8.8", 53) #Send to google recursive DNS, port 53


BLOCKED_DOMAINS = "blocklist.txt"


def load_blocked_domains(filepath):
    blocked = set()
    try:
        with open(filepath, "r") as f:
            for line in f:
                domain = line.strip().lower()
                if domain and not domain.startswith("#"): #ignore empty lines and comments
                    blocked.add(domain)
    except FileNotFoundError:
        print(f"Blocked domains file {filepath} not found.")
    
    return blocked
def is_blocked(domain, blocked_domains):
    for blocked in blocked_domains:
        if domain == blocked or domain.endswith("." + blocked): #if sub domain
            return True
    return False


BLOCKED_DOMAINS = load_blocked_domains(BLOCKED_DOMAINS) #Load the blocked domains from the file into a set for quick lookup

server_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM) #AF_INET = IPv4, INET6 is IPV6, SOCK_DGRAM is UDP socket
server_socket.bind((LISTEN_IP, LISTEN_PORT))

print(f"DNS Listening on {LISTEN_IP}:{LISTEN_PORT}")

while True:
    data, client_address = server_socket.recvfrom(512) #DNS messages are typically less than 512 bytes

    try:

        dns_request = DNSRecord.parse(data) #Parse the received data into a DNSRecord object
        name = dns_request.q.qname #Extract the queried domain name from the DNS request
        type = dns_request.q.qtype #Extract the query type (A, AAAA, etc.) from the DNS request

        print(f"Client {client_address} requested {name} type {type}") #Print the queried domain name and query type

        domain = str(name).rstrip(".").lower() #Convert the queried domain name to a string and remove the trailing dot
        qtype_name = QTYPE[type] 
        
        if is_blocked(domain, BLOCKED_DOMAINS): #check if the domain is in block list and if query type IPv4
           
            if qtype_name == "A": #Only block A records, allow AAAA and other types to pass through
                print(f"BLOCKED: {domain}")
                blocked_reply = dns_request.reply() #Create a DNS reply based on the original request
                #Now we tell the client that for this domain the answer is 0.0.0.0 or in other words, the domain is blocked
                blocked_reply.add_answer(RR(name, QTYPE.A, rdata=A("0.0.0.0")))
                server_socket.sendto(blocked_reply.pack(), client_address) #Pack converts the DNSRecord object back into bytes and send it back to the client
        
            elif qtype_name == "AAAA": #If the query type is AAAA, send sinkhole ::
                print(f"BLOCKED: {domain}")
                blocked_reply = dns_request.reply() #Create a DNS reply based on the original request
                #Now we tell the client that for this domain the answer is 0.0.0.0 or in other words, the domain is blocked
                blocked_reply.add_answer(RR(name, QTYPE.AAAA, rdata=AAAA("::")))
                server_socket.sendto(blocked_reply.pack(), client_address) #Pack converts the DNSRecord object back into bytes and send it back to the client
            else:
                print(f"Blocked domain, but query type {qtype_name} not handled locally")
                # forward unsupported types for now
                upstream_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                upstream_socket.settimeout(5)

                try:
                    upstream_socket.sendto(data, UPSTREAM_DNS)
                    response, _ = upstream_socket.recvfrom(512)
                    server_socket.sendto(response, client_address)
                except socket.timeout:
                    print("Upstream DNS timed out")
                finally:
                    upstream_socket.close()

        else:
            print(f"ALLOWED: {domain}")
            upstream_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM) #Create a new socket to send to upstream DNS
            upstream_socket.settimeout(5) #Set a timeout for the upstream DNS response

    
            try: #try to send if DNS not on block list and wait for response
                upstream_socket.sendto(data, UPSTREAM_DNS) #Send the received data to the upstream DNS server
                response, _ = upstream_socket.recvfrom(512) #Wait for the response from the upstream DNS server

                #send resposne from the upstream DNS back to the original client
                server_socket.sendto(response, client_address) #Send the response back to the original client
                print(f"Forwarded response to {client_address}")

            except socket.timeout: #if timeout occurs
                print(f"Timeout waiting for response from upstream DNS for {client_address}")
                
            finally:
                upstream_socket.close() #Close the upstream socket after use

    except Exception as e:
        print(f"Recieved Non-standard packet from {client_address}: {e}") #If the packet cannot be parsed as a DNS request, print an error message and continue







