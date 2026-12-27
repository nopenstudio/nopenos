#include "internal4.h"
#include "nopenos/orbit_admin.h"
#include <errno.h>
#include <stdio.h>
#include <unistd.h>

static npa_status append(npa_builder *b,const char *text)
{
    return npa_add(b,text,strlen(text),NPA4_MAX_FILE);
}

static unsigned long rss_mib(uint32_t pid)
{
    char path[64];
    snprintf(path,sizeof(path),"/proc/%u/statm",pid);
    FILE *file=fopen(path,"r");
    if (!file) return 0;
    unsigned long total=0,rss=0;
    int fields=fscanf(file,"%lu %lu",&total,&rss);
    fclose(file);
    long pages=sysconf(_SC_PAGESIZE);
    return fields==2 && pages>0 ? rss*(unsigned long)pages/1048576u : 0;
}

static npa_status append_children(npa_builder *json,uint32_t pid)
{
    char path[96],entry[32];
    snprintf(path,sizeof(path),"/proc/%u/task/%u/children",pid,pid);
    FILE *file=fopen(path,"r");
    npa_status status=NPA_OK;
    if (file) {
        unsigned child;
        for (unsigned count=0;count<128 && status==NPA_OK && fscanf(file,"%u",&child)==1;++count) {
            snprintf(entry,sizeof(entry),"%s%u",count?",":"",child);
            status=append(json,entry);
        }
        fclose(file);
    }
    return status;
}

static npa_status snapshot(enum npa4_admin_operation op,npa_buf *out)
{
    orbit_admin_reply snapshot={0};
    int rc=orbit_admin_call((orbit_admin_request){.op=ORBIT_ADMIN_SESSION},&snapshot);
    if (rc) return npa4_errno(-rc);
    npa_builder json={0};
    char row[256];
    npa_status status;
    if (op==NPA4_US_REALMS) {
        snprintf(row,sizeof(row),"{\"Nopenium\":{\"Durum\":\"Çalışıyor\",\"PID\":%u,\"RAM MiB\":%lu},"
                 "\"Windows\":{\"Durum\":\"Kapalı\",\"RAM MiB\":0},"
                 "\"Android\":{\"Durum\":\"Kapalı\",\"RAM MiB\":0}}",snapshot.ticket,rss_mib(snapshot.ticket));
        status=append(&json,row);
    } else if (op==NPA4_US_SERVICES) {
        snprintf(row,sizeof(row),"{\"NopenOS Başlatıcısı\":1,\"Nopenium Görüntü Sunucusu\":%u,"
                 "\"Magma Yönetimi\":\"Etkin\"}",snapshot.action);
        status=append(&json,row);
    } else {
        status=append(&json,"[");
        for (unsigned i=0;status==NPA_OK && i<128;++i) {
            orbit_admin_reply child={0};
            rc=orbit_admin_call((orbit_admin_request){.op=ORBIT_ADMIN_CHILD,.ticket=i},&child);
            if (rc==-ENOENT) break;
            if (rc) { status=npa4_errno(-rc); break; }
            snprintf(row,sizeof(row),"%s{\"Ortam\":\"Nopenium\",\"Üst PID\":%u,"
                     "\"Uygulama Grubu\":%u,\"RAM MiB\":%lu,\"Alt Süreçler\":[",
                     i?",":"",snapshot.ticket,child.ticket,rss_mib(child.ticket));
            status=append(&json,row);
            if (status==NPA_OK) status=append_children(&json,child.ticket);
            if (status==NPA_OK) status=append(&json,"]}");
        }
        if (status==NPA_OK) status=append(&json,"]");
    }
    if (status==NPA_OK) status=npa_finish(&json,out);
    free(json.data);
    return status;
}

npa_status npa4_admin_transport(shell4 *shell,enum npa4_admin_operation op,uint32_t target,uint32_t val,
                               npa_buf *text,uint32_t *number)
{
    if (shell->config.admin)
        return shell->config.admin(shell->config.admin_user,op,target,val,text,number);
    orbit_admin_reply reply={0};
    orbit_admin_request request={0};
    switch (op) {
    case NPA4_US_OPEN: request.op=ORBIT_ADMIN_STATUS; break;
    case NPA4_US_REALMS: case NPA4_US_TREE: case NPA4_US_SERVICES: return snapshot(op,text);
    case NPA4_US_FREEZE: request.op=ORBIT_ADMIN_FREEZE; request.action=target; break;
    case NPA4_US_THAW: request.op=ORBIT_ADMIN_THAW; request.action=target; break;
    case NPA4_US_AFFINITY: request.op=ORBIT_ADMIN_AFFINITY; request.action=target; request.ticket=val; break;
    case NPA4_US_TERMINATE: request.op=ORBIT_ADMIN_TERMINATE; request.action=target; break;
    case NPA4_US_REQUEST: request.op=ORBIT_ADMIN_REQUEST; request.action=target; break;
    case NPA4_US_APPROVE: request.op=ORBIT_ADMIN_APPROVE; request.ticket=target; break;
    case NPA4_US_CANCEL: request.op=ORBIT_ADMIN_CANCEL; request.ticket=target; break;
    default: return NPA_INVALID;
    }
    int rc=orbit_admin_call(request,&reply);
    if ((rc==-ENOENT || rc==-ECONNREFUSED) && op==NPA4_US_OPEN) return NPA4_UNSUPPORTED;
    if (rc) return npa4_errno(-rc);
    *number=op==NPA4_US_REQUEST?reply.ticket:0;
    return NPA_OK;
}

npa_status npa4_admin(nopen_api_ctx_t *ctx,npa_handle h,enum npa4_admin_operation op,uint32_t target,
                      uint32_t value,npa_buf *text,uint32_t *number)
{
    if (!text || !number || op<=NPA4_US_OPEN || op>NPA4_US_CANCEL)
        return NPA_INVALID;
    *text=(npa_buf){0};
    *number=0;
    shell4 *shell;
    npa_status rc=npa4_ready(ctx,NPA4_ADMIN,h,&shell);
    if (rc!=NPA_OK) return rc;
    if (op>=NPA4_US_FREEZE && op<=NPA4_US_TERMINATE && target<=1)
        return NPA_DENIED;
    if (op==NPA4_US_REQUEST && (target<ORBIT_ADMIN_STOP_GRAPHICS || target>ORBIT_ADMIN_POWEROFF))
        return NPA_INVALID;
    bool use_ticket=op==NPA4_US_APPROVE || op==NPA4_US_CANCEL;
    if (use_ticket && (!target || target!=shell->admin_ticket))
        return NPA_DENIED;
    rc=npa4_admin_transport(shell,op,target,value,text,number);
    if (rc==NPA_OK && op==NPA4_US_REQUEST)
        shell->admin_ticket=*number;
    if (use_ticket && (rc==NPA_OK || rc==NPA_NOT_FOUND))
        shell->admin_ticket=0;
    return rc;
}
