#include "napp_native.h"
#include "nopen_script_api1.h"

NP_EXPORT const np_module_v1 *NP_CALL nopen_native_v1(void)
{
    return npa_script_module(NPA_PLUGIN_PROVIDER);
}
