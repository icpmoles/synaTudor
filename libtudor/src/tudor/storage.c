#include "internal.h"

static int host_wipe_records(struct tudor_device *device, const GUID *guid, enum tudor_finger finger);

int tudor_wipe_records(struct tudor_device *device, RECGUID *guid, enum tudor_finger finger) {
    return host_wipe_records(device, (const GUID*) guid, finger);
}

static int native_delete_one(struct tudor_device *device, const GUID *guid, enum tudor_finger finger) {
    winmodule_set_cur(&tudor_adapter_dll->module);
    WINBIO_IDENTITY ident = { .Type = WINBIO_ID_TYPE_GUID, .TemplateGuid = *guid };
    HRESULT hres = tudor_native_storage_adapter->DeleteRecord(device->pipeline, &ident, finger == TUDOR_FINGER_ANY ? WINBIO_SUBTYPE_ANY : (UCHAR) finger);
    log_info("Native storage DeleteRecord(guid=%08x..., finger %d) -> 0x%x", guid->PartA, finger, hres);
    if((LONG) hres >= 0) return 1;
    if(hres == WINBIO_E_DATABASE_NO_SUCH_RECORD) return 0; //Already gone
    return -1;
}

int tudor_delete_enrollment(struct tudor_device *device, RECGUID *guid, enum tudor_finger finger) {
    if(!tudor_native_storage_adapter || !device->pipeline) return host_wipe_records(device, (const GUID*) guid, finger);

    if(guid) {
        int num = native_delete_one(device, (const GUID*) guid, finger);
        if(num < 0) return -1; //Keep the host record if the sensor still has the enrollment
        int num_host = host_wipe_records(device, (const GUID*) guid, finger);
        return num > num_host ? num : num_host;
    }

    //No GUID: delete every enrollment the host knows about, one by one (never a wildcard delete,
    //which would also hit enrollments belonging to Windows)
    int num_deleted = 0;
    bool failed = false;
    while(true) {
        GUID rec_guid;
        enum tudor_finger rec_finger;
        bool found = false;
        cant_fail_ret(pthread_mutex_lock(&device->records_lock));
        for(struct tudor_record *rec = device->records_head; rec; rec = rec->next) {
            if(finger != TUDOR_FINGER_ANY && rec->finger != finger) continue;
            rec_guid = *(GUID*) (void*) &rec->guid;
            rec_finger = rec->finger;
            found = true;
            break;
        }
        cant_fail_ret(pthread_mutex_unlock(&device->records_lock));
        if(!found) break;

        int num = native_delete_one(device, &rec_guid, rec_finger);
        if(num < 0) failed = true;
        else num_deleted += num;
        host_wipe_records(device, &rec_guid, rec_finger);
    }
    return failed ? -1 : num_deleted;
}

static int host_wipe_records(struct tudor_device *device, const GUID *guid, enum tudor_finger finger) {
    cant_fail_ret(pthread_mutex_lock(&device->records_lock));

    //Find the record
    int num_deleted = 0;
    for(struct tudor_record *rec = device->records_head, *nrec = rec ? rec->next : NULL; rec; rec = nrec, nrec = rec ? rec->next : NULL) {
        if(
            (guid == NULL || memcmp(&rec->identity->TemplateGuid, guid, sizeof(GUID)) == 0) && 
            (finger == TUDOR_FINGER_ANY || rec->finger == finger)
        ) {
            //Remove from record list
            if(rec->prev) rec->prev->next = rec->next;
            else device->records_head = rec->next;
            if(rec->next) rec->next->prev = rec->prev;
            free(rec->data);
            free(rec);

            device->result_records_head = device->result_records_cursor = NULL;
            num_deleted++;
        }
    }

    cant_fail_ret(pthread_mutex_unlock(&device->records_lock));
    return num_deleted;
}

bool tudor_add_record(struct tudor_device *device, RECGUID guid, enum tudor_finger finger, const void *data, size_t data_size) {
    cant_fail_ret(pthread_mutex_lock(&device->records_lock));

    //Check for duplicate record
    for(struct tudor_record *rec = device->records_head; rec; rec = rec->next) {
        if(memcmp(&rec->guid, &guid, sizeof(RECGUID)) == 0 && rec->finger == finger) {
            cant_fail_ret(pthread_mutex_unlock(&device->records_lock));
            return false;
        }
    }

    //Create record
    struct tudor_record *rec = malloc(sizeof(struct tudor_record));
    if(!rec) { perror("Couldn't allocate record"); abort(); }

    rec->identity = (WINBIO_IDENTITY*) malloc(sizeof(WINBIO_IDENTITY));
    if(!rec->identity) { perror("Couldn't allocate record identity"); abort(); }
    rec->identity->Type = WINBIO_ID_TYPE_GUID;
    rec->identity->TemplateGuid = *(GUID*) (void*) &guid;

    rec->guid  = guid;
    rec->finger = finger;
    rec->data = malloc(data_size);
    rec->data_size = data_size;
    if(!rec->data)  { perror("Couldn't allocate record data"); abort(); }
    memcpy(rec->data, data, data_size);

    //Add to record list
    rec->prev = NULL;
    rec->next = device->records_head;
    if(device->records_head) device->records_head->prev = rec;
    device->records_head = rec;

    cant_fail_ret(pthread_mutex_unlock(&device->records_lock));
    return true;
}

__winfnc static HRESULT storage_NOTIMPL() {
    log_error("Not implemented storage adapter function called!");
    abort();
}

__winfnc static HRESULT storage_NOP() {
    return ERROR_SUCCESS;
}

__winfnc static HRESULT storage_ControlUnit() {
    return E_INVALIDARG;
}

__winfnc static HRESULT storage_QueryExtendedInfo(WINBIO_PIPELINE *pipeline, WINBIO_EXTENDED_STORAGE_INFO *info, SIZE_T info_size) {
    if(sizeof(WINBIO_EXTENDED_STORAGE_INFO) > info_size) return E_INVALIDARG;
    info->GenericStorageCapabilities = WINBIO_CAPABILITY_MATCHING;
    info->Factor = WINBIO_TYPE_FINGERPRINT;
    info->Specific.Fingerprint.Capabilities = 0;
    return ERROR_SUCCESS;
}

__winfnc static HRESULT storage_AddRecord(WINBIO_PIPELINE *pipeline, WINBIO_STORAGE_RECORD *srec) {
    struct tudor_device *dev = tudor_pipeline_device(pipeline);

    //Validate record
    if(srec->Identity->Type != WINBIO_ID_TYPE_GUID) return E_INVALIDARG;
    if(srec->IndexElementCount != 0 || srec->PayloadBlobSize != 0) return E_INVALIDARG;

    log_verbose("WINBIO storage | AddRecord(guid=%08x... subfactor=%x) called", srec->Identity->TemplateGuid.PartA, srec->SubFactor);
    cant_fail_ret(pthread_mutex_lock(&dev->records_lock));

    //Check for duplicate record
    for(struct tudor_record *rec = dev->records_head; rec; rec = rec->next) {
        if(memcmp(&rec->identity->TemplateGuid, &srec->Identity->TemplateGuid, sizeof(GUID)) == 0 && rec->finger == srec->SubFactor) {
            cant_fail_ret(pthread_mutex_unlock(&dev->records_lock));
            return WINBIO_E_DUPLICATE_ENROLLMENT;
        }
    }

    //Add new record
    struct tudor_record *rec = (struct tudor_record*) malloc(sizeof(struct tudor_record));
    if(!rec) {
        HRESULT hr = winerr_from_errno();
        cant_fail_ret(pthread_mutex_unlock(&dev->records_lock));
        return hr;
    }

    rec->prev = NULL;
    rec->next = dev->records_head;

    rec->identity = (WINBIO_IDENTITY*) malloc(sizeof(WINBIO_IDENTITY));
    if(!rec->identity) {
        HRESULT hr = winerr_from_errno();
        cant_fail_ret(pthread_mutex_unlock(&dev->records_lock));
        return hr;
    }
    *rec->identity = *srec->Identity;

    rec->guid = *(RECGUID*) &srec->Identity->TemplateGuid;
    rec->finger = (enum tudor_finger) srec->SubFactor;
    rec->data = malloc(srec->TemplateBlobSize);
    rec->data_size = srec->TemplateBlobSize;
    if(!rec->data) {
        HRESULT hr = winerr_from_errno();
        free(rec);
        cant_fail_ret(pthread_mutex_unlock(&dev->records_lock));
        return hr;
    }
    memcpy(rec->data, srec->TemplateBlob, rec->data_size);

    if(dev->records_head) dev->records_head->prev = rec;
    dev->records_head = rec;

    cant_fail_ret(pthread_mutex_unlock(&dev->records_lock));
    return ERROR_SUCCESS;
}

__winfnc static HRESULT storage_DeleteRecord(WINBIO_PIPELINE *pipeline, WINBIO_IDENTITY *ident, UCHAR subfactor) {
    struct tudor_device *dev = tudor_pipeline_device(pipeline);

    //Validate identity
    if(ident->Type != WINBIO_ID_TYPE_WILDCARD && ident->Type != WINBIO_ID_TYPE_GUID) return E_INVALIDARG;

    log_verbose("WINBIO storage | DeleteRecord(ID type=%d guid=%08x... subfactor=%x) called", ident->Type, ident->TemplateGuid.PartA, subfactor);
    cant_fail_ret(pthread_mutex_lock(&dev->records_lock));

    //Find the record
    bool any_deleted = false;
    for(struct tudor_record *rec = dev->records_head, *nrec = rec ? rec->next : NULL; rec; rec = nrec, nrec = rec ? rec->next : NULL) {
        if(
            (ident->Type == WINBIO_ID_TYPE_WILDCARD || memcmp(&rec->identity->TemplateGuid, &ident->TemplateGuid, sizeof(GUID)) == 0) && 
            (subfactor == WINBIO_SUBTYPE_ANY || rec->finger == subfactor)
        ) {
            //Remove from record list
            if(rec->prev) rec->prev->next = rec->next;
            else dev->records_head = rec->next;
            if(rec->next) rec->next->prev = rec->prev;
            free(rec->data);
            free(rec->identity);
            free(rec);

            dev->result_records_head = dev->result_records_cursor = NULL;
            any_deleted = true;
        }
    }

    cant_fail_ret(pthread_mutex_unlock(&dev->records_lock));
    return any_deleted ? ERROR_SUCCESS :  WINBIO_E_DATABASE_NO_SUCH_RECORD;
}

__winfnc static HRESULT storage_QueryBySubject(WINBIO_PIPELINE *pipeline, WINBIO_IDENTITY *ident, UCHAR subfactor) {
    struct tudor_device *dev = tudor_pipeline_device(pipeline);

    //Validate identity
    if(ident->Type != WINBIO_ID_TYPE_WILDCARD && ident->Type != WINBIO_ID_TYPE_GUID) return E_INVALIDARG;

    log_verbose("WINBIO storage | QueryBySubject(ID type=%d guid=%08x... subfactor=%x) called", ident->Type, ident->TemplateGuid.PartA, subfactor);
    cant_fail_ret(pthread_mutex_lock(&dev->records_lock));

    //Find the record
    struct tudor_record *prev_res = NULL;
    dev->result_records_head = dev->result_records_cursor = NULL;
    for(struct tudor_record *rec = dev->records_head; rec; rec = rec->next) {
        if(
            (ident->Type == WINBIO_ID_TYPE_WILDCARD || memcmp(&rec->identity->TemplateGuid, &ident->TemplateGuid, sizeof(GUID)) == 0) && 
            (subfactor == WINBIO_SUBTYPE_ANY || rec->finger == subfactor)
        ) {
            log_verbose("WINBIO storage | QueryBySubject | Found record! guid=%08x... finger=%x", rec->identity->TemplateGuid.PartA, rec->finger);

            //Add to result records
            if(prev_res) prev_res->res_next = rec;
            else dev->result_records_head = dev->result_records_cursor = rec;
            rec->res_next = NULL;
            prev_res = rec;
        }
    }

    cant_fail_ret(pthread_mutex_unlock(&dev->records_lock));
    return prev_res ? ERROR_SUCCESS : WINBIO_E_DATABASE_NO_RESULTS;
}

__winfnc static HRESULT storage_QueryByContent(WINBIO_PIPELINE *pipeline, UCHAR subfactor, ULONG index_vec[], SIZE_T index_vec_sz) {
    //Validate index vector
    if(index_vec_sz != 0) return E_INVALIDARG;

    //Forward to QueryBySubject
    log_verbose("WINBIO storage | QueryByContent(subfactor=%x) called", subfactor);
    return storage_QueryBySubject(pipeline, &(WINBIO_IDENTITY) {
        .Type = WINBIO_ID_TYPE_WILDCARD,
        .Null = 0
    }, subfactor);
}

__winfnc static HRESULT storage_GetRecordCount(WINBIO_PIPELINE *pipeline, SIZE_T *num_recs) {
    struct tudor_device *dev = tudor_pipeline_device(pipeline);

    cant_fail_ret(pthread_mutex_lock(&dev->records_lock));

    //Follow result chain
    *num_recs = 0;
    for(struct tudor_record *rec = dev->result_records_head; rec; rec = rec->res_next) (*num_recs)++;

    cant_fail_ret(pthread_mutex_unlock(&dev->records_lock));
    log_verbose("WINBIO storage | GetRecordCount() called -> %lu records", *num_recs);
    return *num_recs ? ERROR_SUCCESS : WINBIO_E_DATABASE_NO_RESULTS;
}

__winfnc static HRESULT storage_FirstRecord(WINBIO_PIPELINE *pipeline) {
    struct tudor_device *dev = tudor_pipeline_device(pipeline);

    log_verbose("WINBIO storage | FirstRecord() called");
    cant_fail_ret(pthread_mutex_lock(&dev->records_lock));

    if(!dev->result_records_head) {
        cant_fail_ret(pthread_mutex_unlock(&dev->records_lock));
        return WINBIO_E_DATABASE_NO_RESULTS;
    }

    dev->result_records_cursor = dev->result_records_head;
    
    cant_fail_ret(pthread_mutex_unlock(&dev->records_lock));
    return ERROR_SUCCESS;
}

__winfnc static HRESULT storage_NextRecord(WINBIO_PIPELINE *pipeline) {
    struct tudor_device *dev = tudor_pipeline_device(pipeline);

    log_verbose("WINBIO storage | NextRecord() called");
    cant_fail_ret(pthread_mutex_lock(&dev->records_lock));

    if(!dev->result_records_head) {
        cant_fail_ret(pthread_mutex_unlock(&dev->records_lock));
        return WINBIO_E_DATABASE_NO_RESULTS;
    }

    struct tudor_record *ncursor = (dev->result_records_cursor ? dev->result_records_cursor->res_next : NULL);
    if(ncursor) dev->result_records_cursor = ncursor;

    cant_fail_ret(pthread_mutex_unlock(&dev->records_lock));
    return ncursor ? ERROR_SUCCESS : WINBIO_E_DATABASE_NO_MORE_RECORDS;
}

__winfnc static HRESULT storage_GetCurrentRecord(WINBIO_PIPELINE *pipeline, WINBIO_STORAGE_RECORD *srec) {
    struct tudor_device *dev = tudor_pipeline_device(pipeline);

    log_verbose("WINBIO storage | GetCurrentRecord() called");
    cant_fail_ret(pthread_mutex_lock(&dev->records_lock));

    if(!dev->result_records_head) {
        cant_fail_ret(pthread_mutex_unlock(&dev->records_lock));
        return WINBIO_E_DATABASE_NO_RESULTS;
    }

    srec->Identity = dev->result_records_cursor->identity;
    srec->SubFactor = (UCHAR) dev->result_records_cursor->finger;
    srec->IndexVector = NULL;
    srec->IndexElementCount = 0;
    srec->TemplateBlob = dev->result_records_cursor->data;
    srec->TemplateBlobSize = dev->result_records_cursor->data_size;
    srec->PayloadBlob = NULL;
    srec->PayloadBlobSize = 0;

    cant_fail_ret(pthread_mutex_unlock(&dev->records_lock));
    return ERROR_SUCCESS;
}

WINBIO_STORAGE_INTERFACE *tudor_storage_adapter = &(WINBIO_STORAGE_INTERFACE) {
    .Version = { 5, 0 },
    .Type = 3,
    .Size = sizeof(WINBIO_STORAGE_INTERFACE),
    .Attach = storage_NOP,
    .Detach = storage_NOP,
    .ClearContext = storage_NOP,
    .CreateDatabase = storage_NOTIMPL,
    .EraseDatabase = storage_NOTIMPL,
    .OpenDatabase = storage_NOTIMPL,
    .CloseDatabase = storage_NOTIMPL,
    .GetDataFormat = storage_NOTIMPL,
    .GetDatabaseSize = storage_NOTIMPL,
    .AddRecord = storage_AddRecord,
    .DeleteRecord = storage_DeleteRecord,
    .QueryBySubject = storage_QueryBySubject,
    .QueryByContent = storage_QueryByContent,
    .GetRecordCount = storage_GetRecordCount,
    .FirstRecord = storage_FirstRecord,
    .NextRecord = storage_NextRecord,
    .GetCurrentRecord = storage_GetCurrentRecord,
    .ControlUnit = storage_ControlUnit,
    .ControlUnitPrivileged = storage_ControlUnit,
    .NotifyPowerChange = (IBIO_SENSOR_NOTIFY_POWER_CHANGE_FN*) storage_NOP,
    .PipelineInit = storage_NOP,
    .PipelineCleanup = storage_NOP,
    .Activate = storage_NOP,
    .Deactivate = storage_NOP,
    .QueryExtendedInfo = storage_QueryExtendedInfo,
    .NotifyDatabaseChange = (IBIO_STORAGE_NOTIFY_DATABASE_CHANGE_FN*) storage_NOP,
    .GetUserState = NULL, //Reserved1
    .IncrementUserState = NULL, //Reserved2
    .UpdateRecordBegin = (IBIO_STORAGE_UPDATE_RECORD_BEGIN_FN*) storage_NOP,
    .UpdateRecordCommit = (IBIO_STORAGE_UPDATE_RECORD_COMMIT_FN*) storage_NOP
};

/* Native storage shim: forwards to the adapter DLL's storage adapter (which keeps the identity on
 * the sensor) and mirrors added/deleted records into the host record list, so the datastore, the
 * CLI and libfprint keep seeing them. */
WINBIO_STORAGE_INTERFACE *tudor_native_storage_adapter;
static WINBIO_STORAGE_INTERFACE shim_storage_adapter;

__winfnc static HRESULT shim_AddRecord(WINBIO_PIPELINE *pipeline, WINBIO_STORAGE_RECORD *srec) {
    HRESULT hres = tudor_native_storage_adapter->AddRecord(pipeline, srec);
    log_verbose("WINBIO native storage | AddRecord(type=%d guid=%08x... subfactor=%x, template %zu B, payload %zu B) -> 0x%x",
        srec->Identity->Type, srec->Identity->TemplateGuid.PartA, srec->SubFactor, (size_t) srec->TemplateBlobSize, (size_t) srec->PayloadBlobSize, hres);
    if(hres != ERROR_SUCCESS) return hres;

    if(srec->Identity->Type == WINBIO_ID_TYPE_GUID) {
        struct tudor_device *dev = tudor_pipeline_device(pipeline);
        if(!tudor_add_record(dev, *(RECGUID*) &srec->Identity->TemplateGuid, (enum tudor_finger) srec->SubFactor, srec->TemplateBlob, srec->TemplateBlobSize))
            log_warn("WINBIO native storage | host record already present for guid=%08x... finger=%x", srec->Identity->TemplateGuid.PartA, srec->SubFactor);
    }
    return ERROR_SUCCESS;
}

__winfnc static HRESULT shim_DeleteRecord(WINBIO_PIPELINE *pipeline, WINBIO_IDENTITY *ident, UCHAR subfactor) {
    HRESULT hres = tudor_native_storage_adapter->DeleteRecord(pipeline, ident, subfactor);
    log_verbose("WINBIO native storage | DeleteRecord(type=%d guid=%08x... subfactor=%x) -> 0x%x", ident->Type, ident->TemplateGuid.PartA, subfactor, hres);
    if(ident->Type == WINBIO_ID_TYPE_GUID || ident->Type == WINBIO_ID_TYPE_WILDCARD) {
        host_wipe_records(tudor_pipeline_device(pipeline), ident->Type == WINBIO_ID_TYPE_GUID ? &ident->TemplateGuid : NULL,
            subfactor == WINBIO_SUBTYPE_ANY ? TUDOR_FINGER_ANY : (enum tudor_finger) subfactor);
    }
    return hres;
}

void tudor_storage_use_native(WINBIO_STORAGE_INTERFACE *native) {
    tudor_native_storage_adapter = native;
    shim_storage_adapter = *native;
    shim_storage_adapter.AddRecord = shim_AddRecord;
    shim_storage_adapter.DeleteRecord = shim_DeleteRecord;
    tudor_storage_adapter = &shim_storage_adapter;
}
