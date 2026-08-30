#!/bin/bash


#Basic scan 
function basic_scan() {
	
	echo "[*]Starting BASIC SCAN.........."
	
	#Saving the result of the scan to the output directory
	TCP_OUTPUT="$OUTPUT_DIR/tcp_scan"
	UDP_OUTPUT="$OUTPUT_DIR/udp_scan"
	
	#TCP scan of the ports 
	echo ".........Starting TCP SCAN........."
	nmap -sS -sV -oA "$TCP_OUTPUT"  "$TARGET" 
	echo
	
	# full UDP  scan takes a long time, so the top 100 UDP ports will be scanned 
	echo ".........Starting UDP SCAN........."
	nmap -sU -sV --top-ports 50 -oA "$UDP_OUTPUT" "$TARGET" 
	echo
	
	echo "Basic scan completed"
	}	
	

#Parsing the result of the scan to make automation easier 
#Strores combined result of TCP scan and UDP scan for open ports whil also highlighting the service , service version and protocol for each open port listed
function parse_nmap_scan() {

	OPEN_PORTS_FILE="$OUTPUT_DIR/open_ports.txt" # Add this line
    > "$OPEN_PORTS_FILE"
    
    # Loop through both TCP and UDP gnmap files
    for file in "$TCP_OUTPUT.gnmap" "$UDP_OUTPUT.gnmap"; do
        if [ -f "$file" ]; then
            grep "/open/" "$file" | awk -F'Ports: ' '{
                split($1, a, " "); 
                ip=a[2]; 
                split($2, b, ","); 
                for(i in b) {
                    if(b[i] ~ /open/) {
                        print ip, b[i]
                    }
                }
            }' | sed 's/\// /g' | awk '{
                # $1=IP, $2=Port, $3=State, $4=Proto, $5=Owner, $6=Service, $7=SunRPC, $8=Version
                # We want: IP ($1) PORT ($2) SERVICE ($6) PROTO ($4) VERSION ($8+)
                version=""; for(i=8; i<=NF; i++) version=version $i " ";
                if(version=="") version="Unknown";
                print $1, $2, $6, $4, version
            }' >> "$OPEN_PORTS_FILE"
        fi
    done

    sort -u "$OPEN_PORTS_FILE" -o "$OPEN_PORTS_FILE"
    
    echo -e "\n[*] Hosts and Services detected:"
    # Use sed to ensure we have a clean display
    column -t "$OPEN_PORTS_FILE"
}
	
	
	
#password list selction	
function select_password_list() {
	
	echo
	read -p "Do you want to provide your own password list ? (y/n): " CHOICE
	
	if [[ "$CHOICE" == "y" ]]; then
		read -p "Enter full path to password list: " PASSLIST
		
		#check if the provided file exists and is a regular file, if not default to bulit-in list
		if [[ ! -f "$PASSLIST" ]]; then
			echo "Invalid file. Using Built-in password list"
			PASSLIST="password.lst"
		fi
	else
		PASSLIST="password.lst"
	fi
	}


#checking weak credentials
function check_weak_creds() {
	echo
	echo "[Stage 2/4] Checking weak credentials......."
	
	select_password_list
	
	USERLIST="username.lst"
	CRED_OUTPUT="$OUTPUT_DIR/weak_credentials.txt" 
	> "$CRED_OUTPUT"
	
	 
	#while loop reads the contenet of each line of open_ports.txt, and splits them 
	# port servvice protocol 
	while read host_ip port service protocol version; do
		
		# Skip non-TCP services, since medusa works primarily with TCP ports
		if [[ "$protocol" != "tcp" ]]; then
			continue
		fi
		
		#For each detected open service, checks what service it is, then see if it matches the 
		#options in the case statements, run medusa if there is a match
		case $service in
			
            ssh|*ssh*|*SSH*)
                echo "[*] Running Medusa against SSH (port $port) on $host_ip:$port..."
                # -t 1: Strictly one thread
				# -T 10: Increase timeout to 10s to let the target CPU breathe
				# -c 3000: Wait 3 seconds between EACH login attempt (Crucial!)
				# -r 5: Wait 5 seconds before retrying if a connection drops
                # -f : To make medusa stop as soon as valid credential is found, reduces noise
                medusa -h "$host_ip" -U "$USERLIST" -P "$PASSLIST" -M ssh -n "$port" -t 1 -T 10 -c 3000 -r 5 -f >> "$CRED_OUTPUT"
                # Add a longer sleep after the whole process to ensure the target resets
                sleep 10
                ;;

            ftp|*ftp*|*vsftpd*)
                echo "[*] Running Medusa against FTP (port $port) on $host_ip:$port..."
                medusa -h "$host_ip" -U "$USERLIST" -P "$PASSLIST"  -M ftp -n "$port" -t 1 -c 1000 -r 1 -T 5 -f >> "$CRED_OUTPUT"
                sleep 3
                ;;

            telnet)
                echo "[*] Running Medusa against TELNET (port $port) on $host_ip:$port..."
                medusa -h "$host_ip" -U "$USERLIST" -P "$PASSLIST" -M telnet -n "$port" -t 1 -c 1000 -r 1 -T 5 -f >> "$CRED_OUTPUT"
                sleep 3
                ;;

            ms-wbt-server)
                echo "[*] Running Medusa against RDP (port $port) on $host_ip:$port..."
                medusa -h "$host_ip" -U "$USERLIST" -P "$PASSLIST" -M rdp -n "$port" -t 1 -c 3000 -r 1 -T 5 -f>> "$CRED_OUTPUT"
                sleep 3
                ;;

        esac
        
        echo
        
	done < "$OUTPUT_DIR/open_ports.txt"

	echo
	echo "Weak credential check completed."
    
	}	
	
	
function vuln_mapping() {
	echo
	echo "[stage 3/4] Running vulnerability mapping"
	
	# Check if open ports file exists. If not, skips vulnerability scan
    if [[ ! -s "$OUTPUT_DIR/open_ports.txt" ]]; then
        echo "No open ports found. Skipping vulnerability mapping."
        return
    fi

	#Extract TCP ports form the open_port.txt file
	# paste -sd "," - converts vertical list to a comma seperated list which is what nmap needs
	PORT_LIST=$(awk '$4=="tcp" {print $2}' "$OPEN_PORTS_FILE" | grep -E '^[0-9]+$' | sort -u | paste -sd "," -)
	
	#check if there are open TCP ports
	if [[ -z "$PORT_LIST" ]]; then
        echo "No TCP ports to analyze."
        return
    fi
	
	echo "[*] Running targeted NSE vulnerability scan..."
	#Run nmap vuln script on found tcp ports, outputs the scan result to nse_vuln.txt
    nmap -sV --script vuln -p "$PORT_LIST" -oN "$OUTPUT_DIR/nse_vuln.txt" "$TARGET"
	
	
	echo
	echo "[*] Running Searchsploit mapping..."

    XML_FILE="$OUTPUT_DIR/tcp_scan.xml"
    VULN_OUTPUT="$OUTPUT_DIR/searchsploit_results.txt"
    #create/clear file if it already exists
    > "$VULN_OUTPUT"
    

    if [[ -f "$XML_FILE" ]]; then
        # Searchsploit parses the versions for ALL hosts in the range automatically
        searchsploit --nmap "$XML_FILE" > "$VULN_OUTPUT"
        echo "[+] Comprehensive Searchsploit results saved to $VULN_OUTPUT"
    else
        echo "[!] Error: XML file not found. Skipping Searchsploit."
    fi
    
    echo
    echo "Vulnerability mapping completed."
	}



function full_scan() {
    echo
    echo "[Stage 1/4] Starting FULL scan..."
	
	#Reusing the basic scan function
    basic_scan
    parse_nmap_scan
    check_weak_creds
    vuln_mapping

    echo
    echo "Full scan completed."
}

#Display summary of scan
function display_summary() {

    echo
    echo "[Stage 4/4] Logging and Exporting..."
    echo
    echo "========== SCAN SUMMARY =========="

    if [[ -f "$OUTPUT_DIR/open_ports.txt" ]]; then
        echo
        echo "[Open Ports]"
        cat "$OUTPUT_DIR/open_ports.txt"
    fi

    if [[ -f "$OUTPUT_DIR/weak_credentials.txt" ]]; then
        echo
        echo "[Weak Credentials Found]"
        grep "SUCCESS" "$OUTPUT_DIR/weak_credentials.txt"
    fi

    if [[ -f "$OUTPUT_DIR/nse_vuln.txt" ]]; then
        echo
        echo "[NSE Vulnerabilities]"
        grep "VULNERABLE" "$OUTPUT_DIR/nse_vuln.txt"
    fi

    echo
    echo "=================================="
}



function search_results() {
	echo
    read -p "Do you want to search inside results? (y/n): " choice

    if [[ "$choice" == "y" ]]; then
        read -p "Enter keyword to search: " keyword
        #Searches for keyword in th
        grep -Ri "$keyword" "$OUTPUT_DIR"
    fi
}


#Export results to a zip file
function export_results() {
	echo
    read -p "Do you want to export results into a ZIP file? (y/n): " choice

    if [[ "$choice" == "y" ]]; then
        ZIP_NAME="project.zip"
        zip -r "$ZIP_NAME" "$OUTPUT_DIR" >/dev/null
        echo "Results saved to $ZIP_NAME"
    fi
}


#Getting User input
function get_user_input() {
	read -p "Enter a Network range/ subnet to scan: " IP
	
	#validating IP address given
	valid_format='^([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2}|-[0-9]{1,3})$'
	
	if [[ ! $IP =~ $valid_format ]]; then
		echo "Error: Invalid format. Use CIDR (10.0.0.0/24) or Range (10.0.0.0-255)."
		exit 1
	fi
	
	TARGET=$IP
	echo "Valid format for IP range / subnet mask detected. Scanning $TARGET..."
	
	
	#Getting output directory
	echo
	read -p "Enter output directory: " OUTPUT_DIR
	
	#validating directory path given
	#Create directory if it doesnt exist
	if [ ! -d "$OUTPUT_DIR" ]; then
		mkdir -p "$OUTPUT_DIR" 2>/dev/null
	fi

	# Check if directory exists and is writable
	if [ -d "$OUTPUT_DIR" ] && [ -w "$OUTPUT_DIR" ]; then
		echo "Directory is valid and writable"
	else
		echo "Invalid directory or permission denied"
		exit 1
	fi
	
	
	
	#---Scan Option selection----
	echo "1) Basic"
	echo "2) Full"
	echo
	
	read -p "Choose the scan type you want: " OPTION
	
	case $OPTION in
		1) 
			SCAN_TYPE="Basic" ;;
		2)
			SCAN_TYPE="Full" ;;
		*) 
			echo "Invalid choice. Choose either option 1 or 2"
	esac

}


get_user_input
	
	
if [[ "$SCAN_TYPE" == "Basic" ]]; then	
		basic_scan
		parse_nmap_scan
		check_weak_creds
elif [[ "$SCAN_TYPE" == "Full" ]]; then
		full_scan
fi

display_summary
search_results
export_results




