"""PACE R13. Standalone metadata-only SLAVE audit derived from R7/R8/R10/R11.
No transport imports, serial device open, ioctl, retry, polling or authorization.
"""
import argparse
from collections import Counter
import errno
import json
import os
from pathlib import Path
import re
import stat
import sys

USB = ("0403", "6001", "DEMO_S01")
BY_ID = Path("/dev/serial/by-id/usb-FTDI_FT232R_USB_UART_DEMO_S01-if00-port0")
BLOCKERS = ["external_ownership_not_attested", "RTS_DTR_open_close_transients_unknown",
            "physical_entrypoint_disabled_pending_field_review"]


def closed():
    return dict(revision=13, role="slave", mode="metadata_only", host_port="1-1",
                host_port_source="configuration, not measured in guest",
                process_scope="current PID namespace only", inventory_candidate=False,
                exclusivity_proven=False, physical_probe_authorized=False,
                serial_opened=False, frames_sent=0, blockers=list(BLOCKERS))


def usb_fields(node):
    # Only read fixed metadata attributes in the Linux sysfs tree.
    node = node.resolve(strict=True)
    if not node.is_relative_to("/sys/devices"):
        raise ValueError("unexpected sysfs path")
    for parent in (node, *node.parents):
        if not parent.is_relative_to("/sys/devices"):
            break
        for key in ("idVendor", "idProduct"):
            try:
                (parent/key).stat()
            except FileNotFoundError:
                continue
            fields = []
            for name in ("idVendor", "idProduct", "serial"):
                path = parent/name
                if not stat.S_ISREG(path.lstat().st_mode):
                    raise ValueError("unexpected sysfs attribute")
                fields.append(path.read_text(encoding="ascii").strip())
            return tuple(fields)
    raise ValueError("USB parent missing")


def device_record(path):
    resolved = path.resolve(strict=True)
    if not re.fullmatch(r"/dev/tty(?:USB|ACM)[0-9]+", str(resolved)):
        raise ValueError("unexpected serial path")
    info = resolved.stat()
    if not stat.S_ISCHR(info.st_mode):
        raise ValueError("not a character device")
    key = os.major(info.st_rdev), os.minor(info.st_rdev)
    sysdev = Path("/sys/dev/char") / ("%d:%d" % key)
    return (str(resolved),key,usb_fields(sysdev))


def devices():
    found,errors = {},Counter()
    for folder,prefix in ((Path("/dev"),("ttyUSB","ttyACM")),
                          (BY_ID.parent,("",)),(Path("/dev/serial/by-path"),("",))):
        try:
            paths=sorted(p for p in folder.iterdir() if p.name.startswith(prefix))
        except FileNotFoundError:
            if folder.name != "by-path":
                errors["directory_missing"] += 1
            continue
        except OSError:
            errors["directory_error"] += 1
            continue
        for path in paths:
            try:
                record=device_record(path)
                key=record[1]
                if key in found and found[key]!=record:
                    errors["inconsistent_alias"]+=1
                found[key]=record
            except (OSError,ValueError,RuntimeError) as exc:
                errors["device_"+type(exc).__name__]+=1
    return list(found.values()),errors


def failure(counts, where, exc):
    if exc.errno==errno.ENOENT:
        kind="vanished"
    elif exc.errno in (errno.EACCES,errno.EPERM):
        kind="denied"
    else:
        kind="other_error"
    counts[where+"_"+kind]+=1


def inspect_self(folder,target,counts):
    # Observe the directory descriptor while scandir is alive. Never read
    # another descriptor's contents or export targets, PIDs or FD numbers.
    hits=0
    with os.scandir(folder) as iterator:
        for entry in iterator:
            try:
                is_dir_fd=os.readlink(entry.path)==str(folder)
            except OSError as exc:
                failure(counts,"self_readlink",exc)
                is_dir_fd=False
            hits+=inspect_fds([(Path(entry.path),is_dir_fd)],True,target,counts)
    return hits


def _identity(st):
    # Only for the watched slot. Never export /proc paths, indices or inode numbers.
    kind=stat.S_IFMT(st.st_mode)
    if kind not in (stat.S_IFCHR,stat.S_IFREG,stat.S_IFDIR,stat.S_IFIFO,stat.S_IFSOCK,stat.S_IFBLK):
        raise ValueError("unclassified")
    if st.st_ino<=0 or st.st_dev<0:
        raise ValueError("incomplete")
    return kind,st.st_dev,st.st_ino,st.st_rdev if kind in (stat.S_IFCHR,stat.S_IFBLK) else None


def _directory_key(folder):
    st=os.stat(folder)
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError("replaced")
    return _identity(st)


def inspect_fds(entries, own, target, counts, *, details=None, pid=None, watch=None, observed=None):
    hits=0
    for fd,was_directory in entries:
        watched=watch is not None and pid == watch[0] and fd.name == watch[1]
        try:
            st=fd.stat()
            if watched:
                try:
                    observed.append(_identity(st))
                except (AttributeError, ValueError, TypeError):
                    counts["other_fd_unclassified"]+=1
            if stat.S_ISCHR(st.st_mode) and (os.major(st.st_rdev),os.minor(st.st_rdev))==target:
                hits+=1
        except OSError as exc:
            label="other_fd"
            if own:
                label="self_directory_fd" if was_directory else "self_fd"
            elif (details is not None and exc.errno == errno.ENOENT and pid
                  and getattr(fd,"name","").isdecimal()):
                # Private for this invocation. Never include these indices in an event.
                details["_vanished"]=(pid,fd.name)
            failure(counts,label,exc)
    return hits


def process_scan(target,proc=Path("/proc"),*,details=None,watch=None):
    counts=Counter()
    own_seen=False
    own_hits=0
    watched_pid_seen=False
    observed=[]
    fd_count=pid_count=0
    # Inspect as entries arrive instead of buffering the whole PID/FD list.
    # Every error is reported to the gate. The scanner never retries.
    try:
        with os.scandir(proc) as processes:
            for pid in processes:
                if not pid.name.isdecimal():
                    continue
                own=int(pid.name)==os.getpid()
                own_seen |= own
                try:
                    folder=proc/pid.name/"fd"
                    if own:
                        hits=inspect_self(folder,target,counts)
                        own_hits=hits
                    else:
                        with os.scandir(folder) as entries:
                            if watch is not None and watch[0]==pid.name:
                                watched_pid_seen=True
                            hits=inspect_fds(((fd,False) for fd in entries),False,target,counts,
                                             details=details,pid=pid.name,watch=watch,observed=observed)
                            if details is not None and details.get("_vanished", (None,))[0]==pid.name:
                                try:
                                    details["_vanished"]=(*details["_vanished"],_directory_key(folder))
                                except (AttributeError, TypeError, ValueError, OSError):
                                    counts["other_directory_unverified"]+=1
                    fd_count+=hits
                    pid_count+=int(hits>0)
                except OSError as exc:
                    failure(counts,"self_fd_directory" if own else "other_fd_directory",exc)
    except OSError as exc:
        failure(counts,"proc_directory",exc)
    if not own_seen:
        counts["self_not_visible_other_error"]+=1
    if watch is not None:
        if not watched_pid_seen:
            counts["other_pid_not_visible"]+=1
        elif not counts:
            # Same single second inventory. Never reopen the target or take a third scan.
            folder=proc/watch[0]/"fd"
            slot=folder/watch[1]
            try:
                if len(watch)!=3 or _directory_key(folder)!=watch[2]:
                    counts["other_directory_changed"]+=1
                elif not observed:
                    try:
                        os.lstat(slot)
                    except FileNotFoundError:
                        pass
                    else:
                        counts["other_fd_late"]+=1
                elif len(observed)!=1 or not stat.S_ISLNK(os.lstat(slot).st_mode):
                    counts["other_fd_ambiguous"]+=1
                else:
                    # Fresh uncached stat, not a second call on a cached DirEntry.
                    end=os.stat(slot)
                    if stat.S_ISCHR(end.st_mode) and (os.major(end.st_rdev),os.minor(end.st_rdev))==target:
                        counts["other_fd_target"]+=1
                    elif _identity(end)!=observed[0]:
                        counts["other_fd_changed"]+=1
                    elif details is not None:
                        details["verified_non_target"]=True
                if _directory_key(folder)!=watch[2]:
                    counts["other_directory_unstable"]+=1
            except OSError as exc:
                failure(counts,"other_fd_recheck",exc)
            except (AttributeError,IndexError,TypeError,ValueError):
                counts["other_fd_unclassified"]+=1
    if details is not None:
        details.update(self_holder_fds=own_hits, self_visible=own_seen)
    return counts,fd_count,pid_count


def evaluate(records,errors,uid,alias,checked,counts,hits,pids):
    result=closed()
    matches=[d for d in records if d[2]==USB]
    unique=len(matches)==1
    record=matches[0] if unique else None
    verified=unique and checked==record and bool(re.fullmatch(r"/dev/ttyUSB[0-9]+",record[0]))
    stable=verified and alias==record
    vanished=sum(v for k,v in counts.items() if k.endswith("_vanished"))
    denied=sum(v for k,v in counts.items() if k.endswith("_denied"))
    other=sum(counts.values())-vanished-denied
    reasons=[]
    if not unique: reasons.append("adapter_missing_or_ambiguous")
    if errors or sum(counts.values()): reasons.append("incomplete_inventory")
    if hits: reasons.append("visible_port_holder")
    if uid!=0: reasons.append("non_root_inventory")
    if not verified: reasons.append("device_verification_failed")
    if not stable: reasons.append("persistent_alias_missing_or_changed")
    result.update(adapter_matches=len(matches),device=record[0] if unique else None,
                  major_minor=list(record[1]) if unique else None,
                  device_identity_verified=verified, persistent_alias_verified=stable,
                  inventory_counts=dict(uid=uid,vanished_proc_entries=vanished,
                                       inaccessible_proc_entries=denied+other,
                                       denied=denied,other_errors=other),
                  proc_detail=dict(counts),device_inventory_errors=sum(errors.values()),
                  device_detail=dict(errors),visible_holder_fds=hits if unique else None,
                  visible_holder_pids=pids if unique else None,
                  reasons=reasons,inventory_candidate=not reasons)
    return result


def preflight():
    if not sys.platform.startswith("linux"):
        return dict(closed(), reasons=["linux_required"])
    try:
        records,errors=devices()
        matches=[d for d in records if d[2]==USB]
        target=matches[0] if len(matches)==1 else None
        try:
            before=device_record(BY_ID)
        except (OSError,ValueError,RuntimeError):
            before=None
            errors["alias_before"]+=1
        counts,hits,pids=process_scan(target[1] if target else None)
        checked=alias=None
        if target:
            try:
                checked=device_record(Path(target[0]))
                after=device_record(BY_ID)
                if before==after:
                    alias=after
            except (OSError,ValueError,RuntimeError):
                errors["recheck"]+=1
        return evaluate(records,errors,os.geteuid(),alias,checked,counts,hits,pids)
    except (OSError,ValueError,RuntimeError) as exc:
        return dict(closed(),reasons=["inventory_unavailable"],error=type(exc).__name__)


def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--preflight",action="store_true",required=True)
    parser.parse_args()
    result=preflight()
    print(json.dumps(result,indent=2,sort_keys=True))
    return 0 if result["inventory_candidate"] else 2


if __name__=="__main__":
    raise SystemExit(main())
