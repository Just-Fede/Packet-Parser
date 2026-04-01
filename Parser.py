def ethernetPDU(input):
    return input[:28]

def destinationMAC(input):
    MAC =  input[:12]
    MACAddres = ''

    position = 1
    for c in MAC:
        MACAddres += c

        if position%2 == 0:
            MACAddres += ':'
        position += 1

    return MACAddres[:17]

def sourceMAC(input):
    MAC = input[12:24]
    MACAddres = ''

    position = 1
    for c in MAC:
        MACAddres += c

        if position%2 == 0:
            MACAddres += ':'
        position += 1

    return MACAddres[:17]

def ethernetType(input):
    protocol =  input [24:28]
    match protocol:
        case '0800':
            return '0800 [ IPv4 ]'
        case '86dd':
            return '86DD [ IPv6 ]'
        case '0806':
            return '0806 [ ARP ]'
        case _:
            return protocol + ' [ Unknow Protocol ]'

def networkPDU(input,version):

    if version ==  '0800 [ IPv4 ]':
        NPDU  = input[28:]
        IHL = int(NPDU[1])
        return NPDU[:IHL*4*2]
    
    elif version ==  '86DD [ IPv6 ]':
        return input[28:108]

def sourceIPv4(input):
    HEX = input[24:32]
    return ".".join(str(int(HEX[i:i+2], 16)) for i in range(0, 8, 2))

def destinationIPv4(input):
    HEX = input[32:40]
    return ".".join(str(int(HEX[i:i+2], 16)) for i in range(0, 8, 2))

def protocol(input):
    protocol = input[18:20]
    match protocol:
        case '01':
            return 'ICMP'
        case '06':
            return 'TCP'
        case '17':
            return 'UDP'
        case _:
            return 'Unkwon Protocol'

def protocolIPv6(input):
    protocol = input[12:14]
    match protocol:
        case '3a':
            return 'ICMPv6'
        case '06':
            return 'TCP'
        case '11':
            return 'UDP'
        case _:
            return 'Unkwon Protocol [' + protocol + ']'

def sourceIPv6(input):
    addres = input[16:48]
    IPv6 = ''
    position = 1
    for c in addres:
        IPv6 += c
        if (position == 4):
            IPv6 += ':'
            position = 0
        position += 1
    return IPv6[:39]

def destinationIPv6(input):
    addres = input[48:80]
    IPv6 = ''
    position = 1
    for c in addres:
        IPv6 += c
        if (position == 4):
            IPv6 += ':'
            position = 0
        position += 1
    return IPv6[:39]

def trasportPDU(input,version):
    if version == '0800 [ IPv4 ]':
        NPDU  = input[28:]
        IHL = int(NPDU[1])
        return NPDU[IHL*4*2:]
    
    elif version == '86DD [ IPv6 ]':
        return input[108:]

def sourcePort(input):
    HEX = input[:4]
    return int(HEX, 16)

def destinationPort(input):
    HEX = input[4:8]
    return int(HEX, 16)

def flag(input):
    HEX = input[26:28]
    match HEX:
        case '10':
            return 'ACK'
        case '01':
            return 'FIN'
        case '02':
            return 'SYN'
        case _:
            return 'Other Flag'
        
def ARP(input):
    return input[28:]

def ARPService(input):
    HEX = input[12:16]
    if HEX == '0001':
        return 'ARP Request'
    elif HEX == '0002':
        return 'ARP Reply'

##############################################################
#Formato: Flusso esadecimale


import os
import sys
os.system('cls')

f = open('Frame.txt','r')

log = open('Log.txt','w')

readLine = 0

errors = []

for line in f:

    if len(line) <= 64:
        continue

    try:
        frame = line

        log.write('\n------------------------------------------------------------------------------------------------------\n')
        readLine += 1
        log.write('Line - ' + str(readLine) + '\n')

        log.write('Frame > ' + frame + '\n')
        log.write('\n[    PHYSICAL LEVEL   ]\n\n')

        PPDU = ethernetPDU(frame)
        log.write('Ethernet PDU > ' + PPDU + '\n')
        log.write('Destination MAC > ' + destinationMAC(PPDU) + '\n')
        log.write('Source MAC > ' + sourceMAC(PPDU) + '\n')
        log.write('Ethernet Type > ' + ethernetType(PPDU) + '\n')

        version = ethernetType(PPDU)

        if version == '0800 [ IPv4 ]' or version == '86DD [ IPv6 ]':
            NPDU = networkPDU(frame,version)

            log.write('\n[        NETWORK LEVEL   ]\n\n')
            log.write('Network PDU > ' + str(NPDU) + '\n')

            match version:

                case '0800 [ IPv4 ]':
                    nProtocol = protocol(NPDU)
                    log.write('Protocol > ' + nProtocol + '\n')
                    
                    log.write('Source IPv4 > ' + sourceIPv4(NPDU) + '\n')
                    log.write('Destination IPv4 > ' + destinationIPv4(NPDU) + '\n')

                case '86DD [ IPv6 ]':
                    log.write('Protocol > ' + protocolIPv6(NPDU) + '\n')
                    nProtocol = protocolIPv6(NPDU)

                    log.write('Source IPv6 > ' + sourceIPv6(NPDU) + '\n')
                    log.write('Destination IPv6 > ' + destinationIPv6(NPDU) + '\n')

            match nProtocol:

                case 'TCP':
                    TPDU = trasportPDU(frame,version)
                    log.write('\n[        TRANSPORT LEVEL   ]\n\n')
                    log.write('Trasport PDU > ' + TPDU + '\n')
                    log.write('Protocol > TCP\n')
                    log.write('Source Port > ' + str(sourcePort(TPDU)) + '\n')
                    log.write('Destination Port > ' + str(destinationPort(TPDU)) + '\n')
                    log.write('Flag > ' + flag(TPDU) + '\n')

                case 'UDP':
                    TPDU = trasportPDU(frame,version)
                    log.write('\n[        TRANSPORT LEVEL   ]\n\n')
                    log.write('Trasport PDU > ' + TPDU + '\n')
                    log.write('Source Port > ' + str(sourcePort(TPDU)) + '\n')
                    log.write('Destination Port > ' + str(destinationPort(TPDU)) + '\n')

        elif version == '0806 [ ARP ]':
            log.write('\n[        ARP      ]\n')
            ARPFrame = ARP(frame)
            log.write('ARP Frame > ' + ARPFrame + '\n')
            log.write('Service > ' + ARPService(ARPFrame) + '\n')

    except Exception:
        errors.append('Error on line ' + str(readLine))
        log.write('################# EXECUTION STOPPED #################')
        continue

print('\n\n[Program Finished]')

print('----------------------------------------------------------------------')
print('Foud ' + str(readLine) + ' frames')
print('Stopped  ' + str(len(errors)) + ' execution: \n')
for e in errors:
    print(e)
f.close()