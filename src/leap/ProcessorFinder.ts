import debug from 'debug';
import { EventEmitter } from 'events';

import { isIPv4 } from 'net';
import { Protocol, MDNSServiceDiscovery, MDNSService } from 'tinkerhub-mdns';
import TypedEmitter from 'typed-emitter';

const logDebug = debug('leap:protocol:discovery');

type ProcessorFinderEvents = {
    discovered: (processorNetInfo: ProcessorNetInfo) => void;
    failed: (error: Error) => void;
};

type HostAndPort = {
    host: string;
    port: number;
};

export type ProcessorNetInfo = {
    processorID: string;
    ipAddress: string;
    systype?: string;
};

export class ProcessorFinder extends (EventEmitter as new () => TypedEmitter<ProcessorFinderEvents>) {
    private discovery?: MDNSServiceDiscovery;

    constructor() {
        super();
    }

    public beginSearching() {
        this.discovery = new MDNSServiceDiscovery({
            type: 'lutron',
            protocol: Protocol.TCP,
        });
        this.discovery.onAvailable((svc: MDNSService) => {
            this.handleDiscovery(svc)
                .then((processorNetInfo: ProcessorNetInfo) => {
                    this.emit('discovered', processorNetInfo);
                })
                .catch((e) => {
                    logDebug('failed to handle discovery:', e);
                    this.emit('failed', e);
                });
        });
    }

    private async handleDiscovery(svc: MDNSService): Promise<ProcessorNetInfo> {
        const systype = svc.data.get('systype');
        if (typeof systype === 'boolean') {
            throw new Error(`got boolean systype with value ${systype}`);
        }

        const ipAddress = this.extractIp(svc.addresses);
        logDebug('got useful ipAddress', ipAddress);

        if (!ipAddress) {
            logDebug('thing without useful address:', svc);
            throw new Error('could not get a useful address');
        }

        const processorID = await this.getProcessorID(svc.id);
        logDebug('extracted processor ID:', processorID);

        return {
            processorID: processorID,
            ipAddress: ipAddress,
            systype: systype,
        };
    }

    public destroy(): void {
        if (this.discovery) {
            this.discovery.destroy();
        }
    }

    private extractIp(haps: HostAndPort[]): string | undefined {
        const ipv6Regex = /^([\da-f]{1,4}:){7}[\da-f]{1,4}$/i;

        for (const hostandport of haps) {
            logDebug('checking', hostandport);

            // prefer the ipv6 address, but only if it's reachable
            // Node's net module replaces the ip-address package, which had
            // open advisories. Behavior is unchanged: only full-form IPv6
            // addresses are considered, and any valid IPv4 address is accepted.
            const ip = hostandport.host;
            if (ipv6Regex.test(ip)) {
                if (!this.isLinkLocalOrLoopbackV6(ip)) {
                    return ip;
                }
            } else if (isIPv4(ip)) {
                return ip;
            } else {
                logDebug('could not parse HostAndPort', hostandport);
            }
        }

        return undefined;
    }

    // `ip` is already known to be a full-form (8-group) IPv6 address.
    private isLinkLocalOrLoopbackV6(ip: string): boolean {
        const groups = ip.split(':').map((g) => parseInt(g, 16));
        // fe80::/10 - the top 10 bits of the first group are 1111111010.
        const linkLocal = (groups[0] & 0xffc0) === 0xfe80;
        // ::1
        const loopback = groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
        return linkLocal || loopback;
    }

    private async getProcessorID(mdnsID: string): Promise<string> {
        // @ts-expect-error: reaching into the serviceData private member lets us
        // avoid having to repeat a query for the SRV record. there's no
        // "official" way to get to it, but we can rely on it implicitly
        // existing.
        const tgt: string = this.discovery!.serviceData.get(mdnsID).SRV._record.target;

        try {
            return tgt.match(/[Ll]utron-(?<id>\w+)\.local/)!.groups!.id.toUpperCase();
        } catch (e) {
            throw new Error(`could not get processor serial number from ${tgt}: ${e}`);
        }
    }
}
