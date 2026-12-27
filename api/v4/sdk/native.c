#include "internal4.h"
#include "napp_native.h"
#include "nopen_native_context.h"

typedef enum {
    OP_fs_open,OP_pwd,OP_cd,OP_list,OP_mkdir,OP_rmdir,OP_exists,OP_read,OP_write,OP_copy,OP_move,
    OP_unlink,OP_info,OP_disk,OP_fs_close,OP_process_open,OP_spawn,OP_send,OP_end_input,
    OP_receive,OP_receive_error,OP_wait,OP_running,OP_interrupt,OP_terminate,OP_process_close,
    OP_env_get,OP_env_set,OP_env_remove,OP_env_list,
    OP_terminal_open,OP_terminal_wait,OP_terminal_key,OP_terminal_line,OP_terminal_size,OP_terminal_clear,
    OP_terminal_close,OP_admin_open,OP_admin_realms,OP_admin_tree,OP_admin_services,OP_admin_freeze,
    OP_admin_thaw,OP_admin_affinity,OP_admin_terminate,OP_admin_request,OP_admin_approve,OP_admin_cancel,OP_admin_close
} operation4;
typedef struct { uint64_t bits; npa_span text; npa_value list; } arg4;
typedef struct { char kind; uint64_t bits; npa_buf text; } result4;

static np_status to_vm(npa_status rc)
{
    static const np_status status[]={NP_OK,NP_E_TYPE,NP_E_RANGE,NP_E_RESOURCE,NP_E_PERMISSION,
        NP_E_NOT_FOUND,NP_E_NATIVE,NP_E_STOP,NP_E_RESOURCE,NP_E_EMPTY,NP_E_NATIVE,NP_E_EMPTY};
    return (unsigned)rc<sizeof(status)/sizeof(*status)?status[rc]:NP_E_NATIVE;
}

static np_status read_arg(np_context *vm,const np_api_v1 *api,np_token value,char type,arg4 *out)
{
    if (type=='P') return NP_OK;
    if (type=='T') {
        const uint8_t *data;
        uint64_t bytes;
        np_status rc=api->text(vm,value,&data,&bytes);
        if (rc!=NP_OK) return rc;
        if (bytes>NPA_MAX_BYTES) return NP_E_RESOURCE;
        out->text=(npa_span){(const char *)data,(size_t)bytes};
        return NP_OK;
    }
    if (type=='L') {
        uint32_t count;
        np_status rc=api->length(vm,value,&count);
        if (rc!=NP_OK) return rc;
        if (count>NPA4_MAX_ARGS) return NP_E_RESOURCE;
        npa_value items[NPA4_MAX_ARGS]={0};
        for (unsigned i=0;rc==NP_OK && i<count;++i) {
            np_token token;
            arg4 item={0};
            rc=api->at(vm,value,i+1,&token);
            if (rc==NP_OK) rc=read_arg(vm,api,token,'T',&item);
            if (rc==NP_OK) rc=to_vm(npa_string(item.text,items+i));
        }
        if (rc==NP_OK) rc=to_vm(npa_list(items,count,&out->list));
        for (unsigned i=0;i<count;++i) npa_drop(items[i]);
        return rc;
    }
    uint32_t tag;
    np_status rc=api->inspect(vm,value,&tag,&out->bits);
    return rc==NP_OK && tag!=NP_TAG_INT?NP_E_TYPE:rc;
}

static npa_status opening(nopen_api_ctx_t *ctx,np_context *vm,np_token token,unsigned grant,const char *path,result4 *out)
{
    if (!nopen_native_policy(vm,token,"os",path,NP_ROLE_READ)) return NPA_DENIED;
    out->kind='I';
    return npa4_open(ctx,grant,&out->bits);
}

static npa_status json_result(npa_status rc,npa_value *value,result4 *out)
{
    out->kind='T';
    if (rc==NPA_OK) rc=npa_json_write(*value,(npa_json_limits){0},&out->text);
    npa_drop(*value);
    return rc;
}

static npa_status code_result(npa_status rc,result4 *out)
{
    if (rc==NPA_CANCELLED) return rc;
    out->kind='I';
    out->bits=(uint64_t)rc;
    return NPA_OK;
}

static uint32_t timeout(uint64_t value)
{
    return value>UINT32_MAX?UINT32_MAX:(uint32_t)value;
}

static npa_status literal(const char *value,result4 *out)
{
    size_t count=strlen(value);
    out->kind='T';
    npa_status rc=npa_alloc_buf(count,&out->text);
    if (rc==NPA_OK) memcpy(out->text.data,value,count);
    return rc;
}

static npa_status action(nopen_api_ctx_t *ctx,np_context *vm,const np_call_v1 *call,operation4 op,
                         arg4 a[5],result4 *out)
{
    npa_handle h=a[0].bits;
    npa_status rc;
    npa_value object={0};
    switch (op) {
    case OP_fs_open: return opening(ctx,vm,call->explicit_args[0],NPA4_FS,"dosya.sistem",out);
    case OP_process_open: return opening(ctx,vm,call->explicit_args[0],NPA4_PROCESS,"süreç",out);
    case OP_terminal_open: return opening(ctx,vm,call->explicit_args[0],NPA4_TERMINAL,"uçbirim",out);
    case OP_admin_open: return opening(ctx,vm,call->explicit_args[0],NPA4_ADMIN,"üs",out);
    case OP_pwd: out->kind='T'; return npa4_pwd(ctx,h,&out->text);
    case OP_cd: return code_result(npa4_cd(ctx,h,a[1].text),out);
    case OP_mkdir: return code_result(npa4_mkdir(ctx,h,a[1].text),out);
    case OP_rmdir: case OP_unlink: return code_result(npa4_remove(ctx,h,a[1].text,op==OP_rmdir),out);
    case OP_write: return code_result(npa4_write(ctx,h,a[1].text,a[2].text),out);
    case OP_copy: return code_result(npa4_copy(ctx,h,a[1].text,a[2].text),out);
    case OP_move: return code_result(npa4_move(ctx,h,a[1].text,a[2].text),out);
    case OP_fs_close: return npa4_close(ctx,h,NPA4_FS_SLOT);
    case OP_terminal_close: return npa4_close(ctx,h,NPA4_TERMINAL_SLOT);
    case OP_admin_close: return npa4_close(ctx,h,NPA4_ADMIN_SLOT);
    case OP_process_close:
        return npa4_close(ctx,h,npa4_payload(ctx,h,NPA4_CHILD_SLOT)?NPA4_CHILD_SLOT:NPA4_PROCESS_SLOT);
    case OP_exists: {
        bool yes=false;
        rc=npa4_exists(ctx,h,a[1].text,&yes);
        out->kind='I';
        out->bits=yes;
        return rc;
    }
    case OP_read:
        out->kind='T';
        rc=npa4_read(ctx,h,a[1].text,&out->text);
        if (npa4_payload(ctx,h,NPA4_FS_SLOT) && rc==NPA_DENIED)
            return literal("E_DENIED",out);
        return rc;
    case OP_list:
        rc=npa4_list(ctx,h,a[1].text,&object);
        return json_result(rc,&object,out);
    case OP_info:
        rc=npa4_info(ctx,h,a[1].text,&object);
        return json_result(rc,&object,out);
    case OP_disk:
        rc=npa4_disk(ctx,h,&object);
        return json_result(rc,&object,out);
    case OP_env_get:
        out->kind='T';
        rc=npa4_env_get(ctx,h,a[1].text,&out->text);
        return rc==NPA_NOT_FOUND?literal("",out):rc;
    case OP_env_set: return code_result(npa4_env_set(ctx,h,a[1].text,a[2].text),out);
    case OP_env_remove: return code_result(npa4_env_remove(ctx,h,a[1].text),out);
    case OP_env_list:
        rc=npa4_env_list(ctx,h,&object);
        return json_result(rc,&object,out);
    case OP_spawn:
        if (a[4].text.len) {
            rc=npa_json_parse(a[4].text,(npa_json_limits){.bytes=65536,.nodes=512,.depth=3},&object);
            if (rc!=NPA_OK) return rc;
        }
        out->kind='I';
        rc=npa4_spawn(ctx,h,a[1].text,a[2].list,a[3].text,object,&out->bits);
        npa_drop(object);
        if ((rc==NPA_DENIED || rc==NPA_NOT_FOUND || rc==NPA_INVALID) &&
            npa4_payload(ctx,h,NPA4_PROCESS_SLOT))
            return NPA_OK; /* zero process handle means no child was started */
        return rc;
    case OP_end_input: return npa4_end_input(ctx,h);
    case OP_send: {
        size_t sent=0;
        rc=npa4_send(ctx,h,a[1].text,timeout(a[2].bits),&sent);
        out->kind='I';
        out->bits=sent;
        return rc==NPA4_TIMEOUT || rc==NPA_EMPTY?NPA_OK:rc;
    }
    case OP_receive: case OP_receive_error:
        out->kind='T';
        rc=npa4_receive(ctx,h,op==OP_receive_error,timeout(a[1].bits),&out->text);
        return rc==NPA4_TIMEOUT || rc==NPA_EMPTY || rc==NPA_NOT_FOUND?literal("",out):rc;
    case OP_wait: {
        int code=0;
        rc=npa4_wait(ctx,h,timeout(a[1].bits),&code);
        out->kind='I';
        out->bits=rc==NPA4_TIMEOUT || rc==NPA_EMPTY?UINT64_MAX:(uint64_t)code;
        return rc==NPA4_TIMEOUT || rc==NPA_EMPTY?NPA_OK:rc;
    }
    case OP_running: {
        bool running=false;
        rc=npa4_running(ctx,h,&running);
        out->kind='I';
        out->bits=running;
        return rc;
    }
    case OP_interrupt: case OP_terminate: return code_result(npa4_signal(ctx,h,op==OP_terminate),out);
    case OP_terminal_wait: {
        unsigned event=0;
        rc=npa4_terminal_wait(ctx,h,timeout(a[1].bits),&event);
        static const char *const names[]={"zaman aşımı","satır","tuş","kesme","son"};
        return rc==NPA_OK || rc==NPA4_TIMEOUT?literal(names[event],out):rc;
    }
    case OP_terminal_key: case OP_terminal_line:
        out->kind='T';
        rc=npa4_terminal_take(ctx,h,op==OP_terminal_line,&out->text);
        return rc==NPA_NOT_FOUND || rc==NPA_EMPTY?literal("",out):rc;
    case OP_terminal_size:
        rc=npa4_terminal_size(ctx,h,&object);
        return json_result(rc,&object,out);
    case OP_terminal_clear: return npa4_terminal_clear(ctx,h);
    default: {
        static const enum npa4_admin_operation admin_ops[]={
            NPA4_US_REALMS,NPA4_US_TREE,NPA4_US_SERVICES,NPA4_US_FREEZE,NPA4_US_THAW,
            NPA4_US_AFFINITY,NPA4_US_TERMINATE,NPA4_US_REQUEST,NPA4_US_APPROVE,NPA4_US_CANCEL};
        if (op<OP_admin_realms || op>OP_admin_cancel || a[1].bits>UINT32_MAX || a[2].bits>UINT32_MAX)
            return NPA_INVALID;
        enum npa4_admin_operation admin=admin_ops[op-OP_admin_realms];
        uint32_t number=0;
        rc=npa4_admin(ctx,h,admin,(uint32_t)a[1].bits,(uint32_t)a[2].bits,&out->text,&number);
        out->kind=op<=OP_admin_services?'T':'I';
        out->bits=number;
        return rc;
    }
    }
}

static np_status bridge(np_context *vm,const np_api_v1 *api,const np_call_v1 *call,operation4 op,const char *types)
{
    nopen_api_ctx_t *ctx=nopen_native_host_data(vm);
    if (!ctx) return NP_E_PERMISSION;
    size_t count=strlen(types);
    if (!call || count>5 || call->explicit_count!=count) return NP_E_ARITY;
    if (npa_cancelled(ctx)) return NP_E_STOP;
    arg4 args[5]={0};
    result4 out={0};
    np_status status=NP_OK;
    for (size_t i=0;status==NP_OK && i<count;++i)
        status=read_arg(vm,api,call->explicit_args[i],types[i],args+i);
    if (status==NP_OK) {
        npa_status rc=action(ctx,vm,call,op,args,&out);
        if (rc==NPA4_UNSUPPORTED) {
            const char msg[]="E_UNSUPPORTED_HOST";
            status=api->fail(vm,NP_E_NATIVE,(const uint8_t *)msg,sizeof(msg)-1);
        } else if (rc==NPA_DENIED) {
            const char msg[]="E_DENIED";
            status=api->fail(vm,NP_E_PERMISSION,(const uint8_t *)msg,sizeof(msg)-1);
        } else status=to_vm(rc);
    }
    if (status==NP_OK && out.kind) {
        np_token result;
        if (out.kind=='I') status=api->scalar(vm,NP_TAG_INT,out.bits,&result);
        else status=api->make_text(vm,(const uint8_t *)out.text.data,out.text.len,&result);
        if (status==NP_OK) status=api->emit(vm,result);
    }
    for (size_t i=0;i<count;++i) npa_drop(args[i].list);
    npa_buf_free(&out.text);
    return status;
}

struct npa_module { const char *provider; const np_module_v1 *module; };
#include "api4_modules.inc"

bool npa4_script_register(nopen_api_ctx_t *ctx,nopen_runtime_t *runtime)
{
    if (!ctx || !runtime) return false;
    for (size_t i=0;i<sizeof(modules)/sizeof(*modules);++i)
        if (!nopen_embed_register_native(runtime,modules[i].provider,modules[i].module,ctx))
            return false;
    return true;
}
